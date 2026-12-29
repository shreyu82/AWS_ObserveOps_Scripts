#!/usr/bin/env python3
"""Validate Datadog monitors and report webhook, Case Management, and email routing."""
import argparse
import csv
import os
import re
import sys
from typing import Any, Dict, Iterable, List, Set, Tuple

import requests
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

DEFAULT_DATADOG_SITE = "datadoghq.com"
REQUEST_TIMEOUT_SECONDS = 60


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Check Datadog monitor IDs and report configured webhooks, cases, and emails."
    )
    parser.add_argument(
        "monitor_ids", nargs="*",
        help="Optional monitor IDs separated by commas, semicolons, or spaces."
    )
    parser.add_argument(
        "--all-active", action="store_true",
        help="Export every accessible published (active) Datadog monitor."
    )
    parser.add_argument(
        "--output",
        default="datadog_monitor_routing_report.csv",
        help="Output CSV path (default: datadog_monitor_routing_report.csv).",
    )
    return parser.parse_args()


def parse_monitor_ids(values: Iterable[str]) -> List[int]:
    monitor_ids: List[int] = []
    seen: Set[int] = set()
    for item in values:
        for raw_id in re.split(r"[,;\s]+", item.strip()):
            if not raw_id:
                continue
            if not raw_id.isdigit() or int(raw_id) <= 0:
                raise ValueError(f"Invalid Monitor ID: {raw_id}")
            monitor_id = int(raw_id)
            if monitor_id not in seen:
                seen.add(monitor_id)
                monitor_ids.append(monitor_id)
    if not monitor_ids:
        raise ValueError("At least one valid Monitor ID is required.")
    return monitor_ids


def normalize_datadog_site(site: str) -> str:
    site = re.sub(r"^https?://", "", site.strip(), flags=re.I).rstrip("/")
    if site.lower().startswith("api."):
        site = site[4:]
    site = site.split("/", 1)[0]
    if not site:
        raise RuntimeError("DD_SITE resolved to an empty value.")
    return site


def datadog_config() -> Tuple[str, str, str]:
    api_key = os.getenv("DD_API_KEY", "").strip()
    app_key = os.getenv("DD_APP_KEY", "").strip()
    site = normalize_datadog_site(os.getenv("DD_SITE", DEFAULT_DATADOG_SITE))
    missing = [name for name, value in (("DD_API_KEY", api_key), ("DD_APP_KEY", app_key)) if not value]
    if missing:
        raise RuntimeError("Missing environment variable(s): " + ", ".join(missing))
    return api_key, app_key, site


def get_datadog_error(response: requests.Response) -> str:
    try:
        payload = response.json()
    except ValueError:
        return response.text.strip() or "No response body returned."
    if isinstance(payload, dict):
        errors = payload.get("errors")
        if isinstance(errors, list):
            return "; ".join(map(str, errors))
        return str(errors or payload.get("error") or payload.get("message") or payload)
    return str(payload)


def fetch_monitor(monitor_id: int, api_key: str, app_key: str, site: str) -> Dict[str, Any]:
    url = f"https://api.{site}/api/v1/monitor/{monitor_id}"
    response = requests.get(
        url,
        headers={
            "DD-API-KEY": api_key,
            "DD-APPLICATION-KEY": app_key,
            "Accept": "application/json",
            "User-Agent": "datadog-monitor-routing-validation/2.0",
        },
        timeout=REQUEST_TIMEOUT_SECONDS,
    )
    if response.status_code == 200:
        payload = response.json()
        if not isinstance(payload, dict):
            raise RuntimeError("Unexpected Datadog response format.")
        return payload
    detail = get_datadog_error(response)
    if response.status_code == 401:
        raise PermissionError(f"Authentication failed: {detail}")
    if response.status_code == 403:
        raise PermissionError(f"Access denied; verify monitors_read permission: {detail}")
    if response.status_code == 404:
        raise LookupError(f"Monitor not found or inaccessible: {detail}")
    if response.status_code == 429:
        raise RuntimeError(f"Rate limited; Retry-After={response.headers.get('Retry-After', 'not provided')}: {detail}")
    raise RuntimeError(f"Datadog returned HTTP {response.status_code}: {detail}")


def fetch_all_active_monitors(api_key: str, app_key: str, site: str) -> List[Dict[str, Any]]:
    """Return all accessible published monitors, using documented ID pagination."""
    url = f"https://api.{site}/api/v1/monitor"
    headers = {
        "DD-API-KEY": api_key,
        "DD-APPLICATION-KEY": app_key,
        "Accept": "application/json",
        "User-Agent": "datadog-monitor-routing-validation/3.0",
    }
    monitors: List[Dict[str, Any]] = []
    seen: Set[int] = set()
    id_offset = 0
    while True:
        response = requests.get(
            url, headers=headers,
            params={"id_offset": id_offset, "with_downtimes": "true"},
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
        if response.status_code != 200:
            raise RuntimeError(
                f"Unable to list Datadog monitors. HTTP {response.status_code}: "
                f"{get_datadog_error(response)}"
            )
        batch = response.json()
        if not isinstance(batch, list):
            raise RuntimeError("Unexpected response while listing Datadog monitors.")
        if not batch:
            break
        new_ids: List[int] = []
        for monitor in batch:
            if not isinstance(monitor, dict) or not monitor.get("id"):
                continue
            monitor_id = int(monitor["id"])
            if monitor_id in seen:
                continue
            seen.add(monitor_id)
            new_ids.append(monitor_id)
            if monitor.get("deleted") is None and monitor.get("draft_status", "published") != "draft":
                monitors.append(monitor)
        if not new_ids:
            break
        next_offset = int(batch[-1].get("id", max(new_ids)))
        if next_offset <= id_offset:
            break
        id_offset = next_offset
    return monitors


def monitor_mute_details(monitor: Dict[str, Any]) -> Tuple[str, str]:
    options = monitor.get("options") if isinstance(monitor.get("options"), dict) else {}
    silenced = options.get("silenced") if isinstance(options.get("silenced"), dict) else {}
    downtimes = monitor.get("matching_downtimes") if isinstance(monitor.get("matching_downtimes"), list) else []
    globally_muted = "*" in silenced
    covered = globally_muted or bool(downtimes)
    details: List[str] = []
    if silenced:
        details.append("silenced=" + ";".join(f"{k}:{v}" for k, v in silenced.items()))
    if downtimes:
        details.append(f"matching_downtimes={len(downtimes)}")
    return ("Yes" if covered else "No", " | ".join(details))

def clean_handle(value: str) -> str:
    return value.rstrip(".,;:!?)]}")


def extract_routing(monitor: Dict[str, Any]) -> Dict[str, List[str]]:
    """Extract routing mentions from message and escalation_message."""
    message = str(monitor.get("message") or "")
    options = monitor.get("options") if isinstance(monitor.get("options"), dict) else {}
    escalation = str(options.get("escalation_message") or "")
    text = message + "\n" + escalation

    email_pattern = r"@[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
    emails = sorted({clean_handle(x) for x in re.findall(email_pattern, text)})
    generic_mentions = {
        clean_handle(x)
        for x in re.findall(r"(?<!\w)@[A-Za-z0-9_.+\-/]+", text)
    }
    email_local_prefixes = {"@" + email[1:].split("@", 1)[0] for email in emails}
    mentions = (generic_mentions - email_local_prefixes).union(emails)
    webhooks = sorted(x for x in mentions if x.lower().startswith("@webhook-"))
    cases = sorted(x for x in mentions if x.lower().startswith("@case-"))
    return {
        "webhooks": webhooks,
        "cases": cases,
        "emails": emails,
        "all_mentions": sorted(mentions),
    }


def display(values: List[str]) -> str:
    return ", ".join(values) if values else "NOT CONFIGURED"


def print_monitor(monitor: Dict[str, Any], routing: Dict[str, List[str]]) -> None:
    print("\n" + "=" * 110)
    print("DATADOG MONITOR ROUTING VALIDATION")
    print("=" * 110)
    print(f"{'Monitor ID':30}: {monitor.get('id', 'N/A')}")
    print(f"{'Monitor Name':30}: {monitor.get('name') or 'N/A'}")
    print(f"{'Monitor Type':30}: {monitor.get('type') or 'N/A'}")
    print(f"{'Monitor State':30}: {monitor.get('overall_state') or 'N/A'}")
    print("-" * 110)
    print(f"{'Webhook(s)':30}: {display(routing['webhooks'])}")
    print(f"{'Case Management / Work Item':30}: {display(routing['cases'])}")
    print(f"{'Email recipient(s)':30}: {display(routing['emails'])}")
    print(f"{'All @ notification handles':30}: {display(routing['all_mentions'])}")
    print("=" * 110)



def write_csv_report(output_path: str, rows: List[Dict[str, Any]]) -> None:
    """Write monitor routing validation results to a UTF-8 CSV file."""
    fieldnames = [
        "monitor_id", "monitor_name", "monitor_type", "monitor_state",
        "created", "modified", "draft_status", "is_muted_or_in_downtime",
        "mute_or_downtime_details", "validation_status", "has_webhook",
        "webhooks", "has_case_management", "case_management",
        "has_email", "emails", "other_notification_handles", "error",
    ]
    with open(output_path, "w", newline="", encoding="utf-8-sig") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    print(f"CSV report written to: {os.path.abspath(output_path)}")


def main() -> int:
    args = parse_args()
    try:
        if not args.all_active and not args.monitor_ids:
            raise ValueError("Provide monitor IDs or use --all-active.")
        if args.all_active and args.monitor_ids:
            raise ValueError("Use either monitor IDs or --all-active, not both.")
        monitor_ids = parse_monitor_ids(args.monitor_ids) if not args.all_active else []
        api_key, app_key, site = datadog_config()
    except (ValueError, RuntimeError) as exc:
        print(f"##vso[task.logissue type=error]{exc}", file=sys.stderr)
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    failures: List[str] = []
    report_rows: List[Dict[str, Any]] = []
    results: List[Tuple[int, str, Dict[str, List[str]]]] = []

    if args.all_active:
        try:
            all_monitors = fetch_all_active_monitors(api_key, app_key, site)
            monitor_items = [(int(m["id"]), m) for m in all_monitors]
            monitor_ids = [item[0] for item in monitor_items]
            print(f"Found {len(monitor_items)} active/published monitors.")
        except (requests.RequestException, RuntimeError, ValueError) as exc:
            print(f"##vso[task.logissue type=error]{exc}", file=sys.stderr)
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
    else:
        monitor_items = [(monitor_id, None) for monitor_id in monitor_ids]

    for monitor_id, listed_monitor in monitor_items:
        try:
            monitor = listed_monitor or fetch_monitor(monitor_id, api_key, app_key, site)
            routing = extract_routing(monitor)
            print_monitor(monitor, routing)
            results.append((monitor_id, str(monitor.get("name") or "N/A"), routing))
            muted, mute_details = monitor_mute_details(monitor)
            known = set(routing["webhooks"] + routing["cases"] + routing["emails"])
            other_handles = [x for x in routing["all_mentions"] if x not in known]
            report_rows.append({
                "monitor_id": monitor_id,
                "monitor_name": monitor.get("name") or "",
                "monitor_type": monitor.get("type") or "",
                "monitor_state": monitor.get("overall_state") or "",
                "created": monitor.get("created") or "",
                "modified": monitor.get("modified") or "",
                "draft_status": monitor.get("draft_status") or "published",
                "is_muted_or_in_downtime": muted,
                "mute_or_downtime_details": mute_details,
                "validation_status": "SUCCESS",
                "has_webhook": "Yes" if routing["webhooks"] else "No",
                "webhooks": ";".join(routing["webhooks"]),
                "has_case_management": "Yes" if routing["cases"] else "No",
                "case_management": ";".join(routing["cases"]),
                "has_email": "Yes" if routing["emails"] else "No",
                "emails": ";".join(routing["emails"]),
                "other_notification_handles": ";".join(other_handles),
                "error": "",
            })
        except (requests.RequestException, LookupError, PermissionError, RuntimeError, ValueError) as exc:
            failure = f"{monitor_id}: {exc}"
            failures.append(failure)
            report_rows.append({
                "monitor_id": monitor_id,
                "monitor_name": "", "monitor_type": "", "monitor_state": "",
                "created": "", "modified": "", "draft_status": "",
                "is_muted_or_in_downtime": "Unknown", "mute_or_downtime_details": "",
                "validation_status": "FAILED",
                "has_webhook": "Unknown", "webhooks": "",
                "has_case_management": "Unknown", "case_management": "",
                "has_email": "Unknown", "emails": "",
                "other_notification_handles": "", "error": str(exc),
            })
            print(f"##vso[task.logissue type=error]{failure}", file=sys.stderr)

    print("\n" + "=" * 110)
    print("ROUTING VALIDATION SUMMARY")
    print("=" * 110)
    print(f"Requested              : {len(monitor_ids)}")
    print(f"Validated              : {len(results)}")
    print(f"Failed                 : {len(failures)}")
    print(f"With webhook           : {sum(bool(r['webhooks']) for _, _, r in results)}")
    print(f"With Case Management   : {sum(bool(r['cases']) for _, _, r in results)}")
    print(f"With email             : {sum(bool(r['emails']) for _, _, r in results)}")
    print(f"Without any of the 3   : {sum(not (r['webhooks'] or r['cases'] or r['emails']) for _, _, r in results)}")
    print("-" * 110)
    for monitor_id, name, routing in results:
        print(
            f"{monitor_id} | {name} | "
            f"Webhook: {display(routing['webhooks'])} | "
            f"Case: {display(routing['cases'])} | "
            f"Email: {display(routing['emails'])}"
        )
    for failure in failures:
        print(f"FAILED | {failure}")
    print("=" * 110)
    write_csv_report(args.output, report_rows)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
