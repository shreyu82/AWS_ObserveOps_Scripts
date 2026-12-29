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

JIRA_WEBHOOK = "@webhook-Datadog_jira_integration"


# ============================================================
# Regex
# ============================================================

EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-])@?"
    r"([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})"
    r"(?![A-Za-z0-9._%+\-])",
    re.IGNORECASE,
)

RECOVERY_BLOCK_RE = re.compile(
    r"{{#is_recovery}}(.*?){{/is_recovery}}",
    re.IGNORECASE | re.DOTALL,
)

# Exact handle match; does not match e.g. "@webhook-Datadog_jira_integration_v2"
JIRA_WEBHOOK_RE = re.compile(
    r"(?<![\w@])" + re.escape(JIRA_WEBHOOK) + r"(?![\w@-])"
)


# ============================================================
# Arguments
#
# IMPORTANT:
# There is NO positional monitor_id argument.
# ============================================================

def parse_args():

    parser = argparse.ArgumentParser(
        description=(
            "Export Datadog monitors to CSV. "
            "Optionally filter monitors using monitor tags."
        )
    )

    parser.add_argument(
        "--monitor-tags",
        dest="monitor_tags",
        default=None,
        help=(
            "Comma-separated Datadog monitor tags. "
            'Example: "managed-by:terraform,severity:high"'
        ),
    )

    parser.add_argument(
        "--output",
        default="datadog_monitor_email_routes.csv",
        help=(
            "Output CSV filename/path. "
            "Default: datadog_monitor_email_routes.csv"
        ),
    )

    return parser.parse_args()


# ============================================================
# Utility Functions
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
# Alert / Recovery Email Extraction
# ============================================================

def extract_email_routes(message):
    """
    Extract alert and recovery email addresses from
    the Datadog monitor notification message.

    Recovery email addresses are extracted from:

        {{#is_recovery}}
        ...
        {{/is_recovery}}

    If no recovery-specific recipients are configured,
    alert recipients are also used as recovery recipients.
    """

    message = message or ""

    recovery_blocks = RECOVERY_BLOCK_RE.findall(
        message
    )

    recovery_emails = extract_emails(
        "\n".join(recovery_blocks)
    )

    message_without_recovery = RECOVERY_BLOCK_RE.sub(
        "",
        message,
    )

    alert_emails = extract_emails(
        message_without_recovery
    )

    if not recovery_emails:
        recovery_emails = list(alert_emails)

    return alert_emails, recovery_emails


# ============================================================
# Priority / No Data / Jira Webhook
# ============================================================

def get_priority(monitor):
    """
    Return monitor priority as "P1".."P5", or "" if not set.
    """

    priority = monitor.get("priority")

    if priority in (1, 2, 3, 4, 5):
        return f"P{priority}"

    return ""


def get_no_data(monitor):
    """
    Return "Yes" if the monitor is currently in No Data state,
    "No" if it is in another state, or "" if no state is returned.
    """

    state = (
        monitor.get("overall_state") or ""
    ).strip().casefold()

    if not state:
        return ""

    return "Yes" if state == "no data" else "No"


def has_jira_webhook(monitor):
    """
    Return True if the monitor message mentions
    @webhook-Datadog_jira_integration.
    """

    return bool(
        JIRA_WEBHOOK_RE.search(
            monitor.get("message") or ""
        )
    )


# ============================================================
# Environment Detection
# ============================================================

def detect_environment(tags):
    """
    Attempt to determine environment from monitor tags.

    Supported examples:

        env:prod
        environment:production
        stage:staging
    """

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
# Datadog Configuration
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
            "ERROR: Missing required Datadog credentials "
            f"in .env: {', '.join(missing)}",
            file=sys.stderr,
        )

        sys.exit(1)

    return api_key, app_key, site


# ============================================================
# Fetch Datadog Monitors
# ============================================================

def fetch_all_monitors(monitor_tags=None):

    api_key, app_key, site = get_config()

    url = f"https://api.{site}/api/v1/monitor"

    headers = {
        "DD-API-KEY": api_key,
        "DD-APPLICATION-KEY": app_key,
        "Accept": "application/json",
    }

    monitors = []
    seen_ids = set()

    id_offset = 0

    print()
    print("=" * 72)
    print(" DATADOG MONITOR EXPORT")
    print("=" * 72)
    print()

    print(f"Datadog Site : {site}")

    if monitor_tags:
        print(f"Monitor Tags : {monitor_tags}")
    else:
        print("Monitor Tags : ALL")

    print()
    print("Fetching monitors from Datadog...")
    print()

    while True:

        params = {
            "id_offset": id_offset,
        }

        if monitor_tags:
            params["monitor_tags"] = monitor_tags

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
                f"ERROR: Datadog API returned HTTP {status}",
                file=sys.stderr,
            )

            print(
                body,
                file=sys.stderr,
            )

            sys.exit(1)

        except requests.RequestException as exc:

            print(
                f"ERROR: Datadog API request failed: {exc}",
                file=sys.stderr,
            )

            sys.exit(1)

        if not isinstance(batch, list):

            print(
                "ERROR: Unexpected Datadog API response.",
                file=sys.stderr,
            )

            sys.exit(1)

        if not batch:
            break

        new_monitors = 0

        for monitor in batch:

            monitor_id = monitor.get("id")

            if monitor_id not in seen_ids:

                monitors.append(
                    monitor
                )

                seen_ids.add(
                    monitor_id
                )

                new_monitors += 1

        print(
            f"Fetched batch : {len(batch):5} | "
            f"New : {new_monitors:5} | "
            f"Total : {len(monitors):5}"
        )

        last_id = batch[-1].get("id")

        if last_id is None:
            break

        if last_id == id_offset:
            break

        if new_monitors == 0:
            break

        id_offset = last_id

    return monitors


# ============================================================
# Build CSV Record
# ============================================================

def build_row(monitor):

    tags = monitor.get("tags") or []

    alert_emails, recovery_emails = extract_email_routes(
        monitor.get("message", "")
    )

    return {
        "monitor_id": monitor.get("id", ""),
        "monitor_name": monitor.get("name", ""),
        "monitor_type": monitor.get("type", ""),
        "environment": detect_environment(tags),
        "tags": ";".join(tags),
        "alert_emails": ";".join(alert_emails),
        "alert_recovery_emails": ";".join(recovery_emails),
        "priority": get_priority(monitor),
        "no_data": get_no_data(monitor),
        "jira_webhook_configured": (
            "Yes" if has_jira_webhook(monitor) else "No"
        ),
    }


# ============================================================
# Resolve Output Path
# ============================================================

def resolve_output_path(output_arg):

    path = Path(
        output_arg
    ).expanduser()

    if not path.is_absolute():

        path = Path.cwd() / path

    if path.suffix.lower() != ".csv":

        path = path.with_suffix(
            ".csv"
        )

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
        "priority",
        "no_data",
        "jira_webhook_configured",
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
                writer.writerow(build_row(monitor))

    except OSError as exc:
        print(
            f"ERROR: Could not write CSV: {exc}",
            file=sys.stderr,
        )
        sys.exit(1)


# ============================================================
# Display Summary
# ============================================================

def display_summary(
    monitors,
    output_path,
    monitor_tags,
):

    with_alert_email = 0
    without_alert_email = 0
    with_recovery_email = 0

    priority_counts = {
        "P1": 0,
        "P2": 0,
        "P3": 0,
        "P4": 0,
        "P5": 0,
        "": 0,
    }

    no_data_count = 0
    with_jira_webhook = 0
    without_jira_webhook = 0

    for monitor in monitors:

        alert_emails, recovery_emails = extract_email_routes(
            monitor.get(
                "message",
                "",
            )
        )

        if alert_emails:
            with_alert_email += 1
        else:
            without_alert_email += 1

        if recovery_emails:
            with_recovery_email += 1

        priority_counts[get_priority(monitor)] += 1

        if get_no_data(monitor) == "Yes":
            no_data_count += 1

        if has_jira_webhook(monitor):
            with_jira_webhook += 1
        else:
            without_jira_webhook += 1

    print()
    print("=" * 72)
    print(" EXPORT COMPLETED SUCCESSFULLY")
    print("=" * 72)
    print()

    if monitor_tags:

        print(
            f"Monitor tag filter     : {monitor_tags}"
        )

    else:

        print(
            "Monitor tag filter     : ALL"
        )

    print(
        f"Total monitors         : {len(monitors)}"
    )

    print(
        f"With alert email       : {with_alert_email}"
    )

    print(
        f"Without alert email    : {without_alert_email}"
    )

    print(
        f"With recovery email    : {with_recovery_email}"
    )

    print()

    for label in ("P1", "P2", "P3", "P4", "P5"):

        print(
            f"Priority {label}            : {priority_counts[label]}"
        )

    print(
        f"No priority            : {priority_counts['']}"
    )

    print(
        f"In No Data state       : {no_data_count}"
    )

    print()

    print(
        f"With Jira webhook      : {with_jira_webhook}"
    )

    print(
        f"Without Jira webhook   : {without_jira_webhook}"
    )

    print()

    print(
        f"CSV file               : {output_path}"
    )

    print()


# ============================================================
# Main
# ============================================================

def main():

    args = parse_args()

    monitors = fetch_all_monitors(
        monitor_tags=args.monitor_tags
    )

    if not monitors:

        print()
        print("=" * 72)
        print(" NO MONITORS FOUND")
        print("=" * 72)
        print()

        if args.monitor_tags:

            print(
                "No monitors matched monitor tag(s): "
                f"{args.monitor_tags}"
            )

        else:

            print(
                "No Datadog monitors were returned."
            )

        print()

        sys.exit(0)

    output_path = resolve_output_path(
        args.output
    )

    print()

    print(
        f"Matched monitors : {len(monitors)}"
    )

    print(
        "Writing CSV..."
    )

    write_csv(
        monitors,
        output_path,
    )

    display_summary(
        monitors,
        output_path,
        args.monitor_tags,
    )


# ============================================================
# Program Entry Point
# ============================================================

if __name__ == "__main__":
    main()