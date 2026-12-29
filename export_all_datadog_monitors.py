#!/usr/bin/env python3

import argparse
import csv
import os
import re
import sys
from pathlib import Path

import requests
from dotenv import load_dotenv


# ============================================================
# Configuration
# ============================================================

SCRIPT_DIR = Path(__file__).resolve().parent
load_dotenv(SCRIPT_DIR / ".env")


# ============================================================
# Regex
# ============================================================

EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-])@?([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})(?![A-Za-z0-9._%+\-])",
    re.IGNORECASE,
)

RECOVERY_BLOCK_RE = re.compile(
    r"{{#is_recovery}}(.*?){{/is_recovery}}",
    re.IGNORECASE | re.DOTALL,
)


# ============================================================
# Arguments
# ============================================================

def parse_args():
    parser = argparse.ArgumentParser(
        description="Export ALL Datadog monitors and email routes to CSV."
    )

    parser.add_argument(
        "--output",
        default="datadog_all_monitor_email_routes.csv",
        help="Output CSV filename/path.",
    )

    return parser.parse_args()


# ============================================================
# Utility
# ============================================================

def unique_preserve_order(values):
    seen = set()
    result = []

    for value in values:
        key = value.lower()

        if key not in seen:
            seen.add(key)
            result.append(value)

    return result


def extract_emails(text):
    return unique_preserve_order(
        match.group(1)
        for match in EMAIL_RE.finditer(text or "")
    )


# ============================================================
# Email routing
# ============================================================

def extract_email_routes(message):

    message = message or ""

    # --------------------------------------------------------
    # Recovery recipients
    # --------------------------------------------------------

    recovery_blocks = RECOVERY_BLOCK_RE.findall(message)

    recovery_emails = extract_emails(
        "\n".join(recovery_blocks)
    )

    # --------------------------------------------------------
    # Alert recipients
    # --------------------------------------------------------

    message_without_recovery = RECOVERY_BLOCK_RE.sub(
        "",
        message,
    )

    alert_emails = extract_emails(
        message_without_recovery
    )

    # If recovery routing is not separately defined,
    # use the alert email list.
    if not recovery_emails:
        recovery_emails = list(alert_emails)

    return alert_emails, recovery_emails


# ============================================================
# Environment detection
# ============================================================

def detect_environment(tags):

    tags = tags or []

    preferred_keys = (
        "environment",
        "env",
        "stage",
    )

    for key in preferred_keys:

        prefix = f"{key}:"

        for tag in tags:

            if tag.lower().startswith(prefix):

                return tag.split(
                    ":",
                    1,
                )[1].strip()

    return ""


# ============================================================
# Datadog configuration
# ============================================================

def get_config():

    api_key = os.getenv(
        "DD_API_KEY",
        "",
    ).strip()

    app_key = os.getenv(
        "DD_APP_KEY",
        "",
    ).strip()

    site = os.getenv(
        "DD_SITE",
        "datadoghq.com",
    ).strip()

    missing = []

    if not api_key:
        missing.append("DD_API_KEY")

    if not app_key:
        missing.append("DD_APP_KEY")

    if missing:

        print(
            f"ERROR: Missing in .env: {', '.join(missing)}",
            file=sys.stderr,
        )

        sys.exit(1)

    return api_key, app_key, site


# ============================================================
# Datadog API
# ============================================================

def fetch_all_monitors():

    api_key, app_key, site = get_config()

    url = f"https://api.{site}/api/v1/monitor"

    headers = {
        "DD-API-KEY": api_key,
        "DD-APPLICATION-KEY": app_key,
        "Accept": "application/json",
    }

    monitors = []

    id_offset = 0

    print("")
    print("==============================================")
    print(" Datadog Monitor Export")
    print("==============================================")
    print("")
    print(f"Datadog Site : {site}")
    print("Fetching monitors...")
    print("")

    while True:

        params = {
            "id_offset": id_offset,
        }

        try:

            response = requests.get(
                url,
                headers=headers,
                params=params,
                timeout=60,
            )

            response.raise_for_status()

            batch = response.json()

        except requests.HTTPError as exc:

            status = (
                exc.response.status_code
                if exc.response is not None
                else "unknown"
            )

            body = (
                exc.response.text
                if exc.response is not None
                else str(exc)
            )

            print(
                f"ERROR: Datadog API returned HTTP {status}: {body}",
                file=sys.stderr,
            )

            sys.exit(1)

        except requests.RequestException as exc:

            print(
                f"ERROR: Datadog API request failed: {exc}",
                file=sys.stderr,
            )

            sys.exit(1)

        if not batch:
            break

        monitors.extend(batch)

        print(
            f"Fetched: {len(monitors)} monitors"
        )

        # Datadog id_offset pagination:
        # use last returned monitor ID for next request.
        last_id = batch[-1].get("id")

        if not last_id:
            break

        # Safety check against accidental infinite loop.
        if last_id == id_offset:
            break

        id_offset = last_id

    return monitors


# ============================================================
# Build CSV row
# ============================================================

def build_row(monitor):

    tags = monitor.get("tags") or []

    alert_emails, recovery_emails = extract_email_routes(
        monitor.get(
            "message",
            "",
        )
    )

    creator = monitor.get("creator") or {}

    return {

        "monitor_id":
            monitor.get("id", ""),

        "monitor_name":
            monitor.get("name", ""),

        "monitor_type":
            monitor.get("type", ""),

        "environment":
            detect_environment(tags),

        "tags":
            ";".join(tags),

        "alert_emails":
            ";".join(alert_emails),

        "alert_recovery_emails":
            ";".join(recovery_emails),

        "query":
            monitor.get("query", ""),

        "priority":
            monitor.get("priority", ""),

        "created":
            monitor.get("created", ""),

        "modified":
            monitor.get("modified", ""),

        "creator":
            creator.get(
                "email",
                creator.get("name", ""),
            ),

    }


# ============================================================
# Output path
# ============================================================

def resolve_output_path(output_arg):

    path = Path(
        output_arg
    ).expanduser()

    if not path.is_absolute():

        path = Path.cwd() / path

    if path.suffix.lower() != ".csv":

        path = path.with_suffix(".csv")

    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    return path.resolve()


# ============================================================
# Write CSV
# ============================================================

def write_csv(monitors, output_path):

    fieldnames = [
        "monitor_id",
        "monitor_name",
        "monitor_type",
        "environment",
        "tags",
        "alert_emails",
        "alert_recovery_emails",
        "query",
        "priority",
        "created",
        "modified",
        "creator",
    ]

    try:

        with output_path.open(
            "w",
            newline="",
            encoding="utf-8-sig",
        ) as handle:

            writer = csv.DictWriter(
                handle,
                fieldnames=fieldnames,
                quoting=csv.QUOTE_MINIMAL,
            )

            writer.writeheader()

            for monitor in monitors:

                writer.writerow(
                    build_row(monitor)
                )

    except OSError as exc:

        print(
            f"ERROR: Could not write CSV: {exc}",
            file=sys.stderr,
        )

        sys.exit(1)


# ============================================================
# Main
# ============================================================

def main():

    args = parse_args()

    monitors = fetch_all_monitors()

    if not monitors:

        print("No Datadog monitors found.")
        sys.exit(0)

    output_path = resolve_output_path(
        args.output
    )

    print("")
    print("Writing CSV...")

    write_csv(
        monitors,
        output_path,
    )

    # --------------------------------------------------------
    # Summary
    # --------------------------------------------------------

    monitors_with_alert_email = 0
    monitors_without_alert_email = 0
    monitors_with_recovery_email = 0

    for monitor in monitors:

        alert_emails, recovery_emails = extract_email_routes(
            monitor.get(
                "message",
                "",
            )
        )

        if alert_emails:
            monitors_with_alert_email += 1
        else:
            monitors_without_alert_email += 1

        if recovery_emails:
            monitors_with_recovery_email += 1

    print("")
    print("==============================================")
    print(" Export Completed Successfully")
    print("==============================================")
    print("")
    print(f"Total monitors        : {len(monitors)}")
    print(
        f"With alert email      : "
        f"{monitors_with_alert_email}"
    )
    print(
        f"Without alert email   : "
        f"{monitors_without_alert_email}"
    )
    print(
        f"With recovery email   : "
        f"{monitors_with_recovery_email}"
    )
    print("")
    print(f"CSV file              : {output_path}")
    print("")


if __name__ == "__main__":
    main()