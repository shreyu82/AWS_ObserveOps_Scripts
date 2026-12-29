"""
Datadog Newly Created Monitor Status Checker
=============================================

DESCRIPTION
-----------
This script retrieves Datadog monitors created within a user-specified
number of previous days.

For each monitor, the script displays:

- Monitor ID
- Monitor name
- Monitor type
- Creation timestamp
- Creator
- Configuration status
- Current evaluation state
- Status interpretation or reason


STATUS INTERPRETATION
---------------------

1. ENABLED
   The monitor is published, and no active monitor-level mute or
   matching downtime was detected.

2. ENABLED BUT MUTED
   The monitor is published, but notifications are silenced for one
   or more scopes.

3. ENABLED BUT IN DOWNTIME
   The monitor is published, but an active Datadog downtime currently
   applies to it.

4. DISABLED / DRAFT
   The monitor is saved as a draft and is not active for normal
   alert notifications.

5. OVERALL STATE
   The overall_state value represents the monitor's current evaluation
   result, such as OK, Alert, Warn, or No Data.

   Important:
   overall_state does not indicate whether the monitor is enabled or
   disabled. An enabled monitor can have an overall state of OK, Alert,
   Warn, or No Data.


SETUP HELP
----------

1. Install the required Python packages:

   pip install requests python-dotenv

2. Create a .env file in the same directory as this script.

3. Add the following variables to the .env file:

   DD_API_KEY=your_datadog_api_key
   DD_APP_KEY=your_datadog_application_key
   DD_SITE=datadoghq.com

4. Run the script:

   python detect_new_monitors.py

5. Enter the number of previous days when prompted:

   Enter the number of previous days to check: 7


SECURITY
--------
Never commit the .env file to Git.

Add the following entry to your .gitignore file:

.env


LIMITATIONS
-----------
- Status is interpreted from data returned by the Datadog Monitor API.
- A published monitor is treated as enabled.
- A published monitor can still be muted or covered by downtime.
- Scope-level silencing may affect only selected monitor groups.
- API and application keys must have permission to read monitors.
"""

import os
import sys
from datetime import datetime, timedelta, timezone

import requests
from dotenv import load_dotenv


# Load environment variables from the local .env file.
load_dotenv()


DD_API_KEY = os.getenv("DD_API_KEY")
DD_APP_KEY = os.getenv("DD_APP_KEY")
DD_SITE = os.getenv("DD_SITE", "datadoghq.com").strip()


def validate_environment_variables():
    """
    Validate that the required Datadog credentials are available.
    """

    missing_variables = []

    if not DD_API_KEY:
        missing_variables.append("DD_API_KEY")

    if not DD_APP_KEY:
        missing_variables.append("DD_APP_KEY")

    if missing_variables:
        print("\nERROR: Required environment variables are missing.")
        print(
            "Missing variables: "
            + ", ".join(missing_variables)
        )
        print("\nAdd them to your .env file:")
        print("DD_API_KEY=your_datadog_api_key")
        print("DD_APP_KEY=your_datadog_application_key")
        print("DD_SITE=datadoghq.com")
        sys.exit(1)


def ask_number_of_days():
    """
    Ask the user how many previous days should be checked.

    Only a positive whole number is accepted.
    """

    while True:
        user_input = input(
            "\nEnter the number of previous days to check "
            "for newly created monitors: "
        ).strip()

        try:
            days = int(user_input)

            if days <= 0:
                print("Please enter a number greater than 0.")
                continue

            return days

        except ValueError:
            print(
                "Invalid input. Please enter a whole number, "
                "for example: 1, 7, or 30."
            )


def normalize_site(site):
    """
    Normalize the Datadog site value.

    Supported examples:

    datadoghq.com
    datadoghq.eu
    us3.datadoghq.com
    us5.datadoghq.com
    ap1.datadoghq.com
    ap2.datadoghq.com

    If the user provides api.datadoghq.com, the existing api prefix
    is retained.
    """

    normalized_site = site.lower()

    normalized_site = normalized_site.replace(
        "https://",
        ""
    ).replace(
        "http://",
        ""
    ).rstrip("/")

    if normalized_site.startswith("api."):
        return normalized_site

    return f"api.{normalized_site}"


def parse_datadog_datetime(timestamp):
    """
    Convert a Datadog timestamp into a timezone-aware datetime object.

    Returns None when the timestamp is missing or invalid.
    """

    if not timestamp:
        return None

    try:
        normalized_timestamp = timestamp.replace(
            "Z",
            "+00:00"
        )

        parsed_time = datetime.fromisoformat(
            normalized_timestamp
        )

        # If the API returns a timestamp without timezone information,
        # treat it as UTC.
        if parsed_time.tzinfo is None:
            parsed_time = parsed_time.replace(
                tzinfo=timezone.utc
            )

        return parsed_time.astimezone(timezone.utc)

    except (ValueError, TypeError):
        return None


def get_creator(monitor):
    """
    Extract readable creator information from a monitor object.
    """

    creator = monitor.get("creator") or {}

    return (
        creator.get("email")
        or creator.get("handle")
        or creator.get("name")
        or creator.get("id")
        or "Unknown"
    )


def get_draft_status(monitor):
    """
    Obtain the monitor draft status.

    Depending on the API response, draft_status may appear at the
    monitor level or inside the options object.
    """

    options = monitor.get("options") or {}

    draft_status = (
        monitor.get("draft_status")
        or options.get("draft_status")
        or "published"
    )

    return str(draft_status).lower()


def format_silenced_scopes(silenced):
    """
    Convert Datadog silenced scope details into readable text.

    Example silenced data:

    {
        "*": null,
        "host:server01": 1790000000
    }
    """

    formatted_scopes = []

    for scope, end_time in silenced.items():
        if end_time is None:
            formatted_scopes.append(
                f"{scope} (indefinitely)"
            )
            continue

        try:
            end_datetime = datetime.fromtimestamp(
                int(end_time),
                tz=timezone.utc
            )

            formatted_scopes.append(
                f"{scope} until "
                f"{end_datetime.isoformat()}"
            )

        except (ValueError, TypeError, OSError):
            formatted_scopes.append(scope)

    return ", ".join(formatted_scopes)


def get_matching_downtime_ids(matching_downtimes):
    """
    Extract matching downtime IDs from the monitor response.
    """

    downtime_ids = []

    for downtime in matching_downtimes:
        if not isinstance(downtime, dict):
            continue

        downtime_id = downtime.get("id")

        if downtime_id is not None:
            downtime_ids.append(str(downtime_id))

    return downtime_ids


def get_monitor_status(monitor):
    """
    Determine whether a monitor is enabled, draft, muted, or covered
    by downtime.

    Status priority:

    1. Draft
    2. Muted
    3. Matching downtime
    4. Enabled
    """

    options = monitor.get("options") or {}

    draft_status = get_draft_status(monitor)
    silenced = options.get("silenced") or {}
    matching_downtimes = (
        monitor.get("matching_downtimes")
        or monitor.get("matchingDowntimes")
        or []
    )

    if draft_status == "draft":
        return {
            "status": "DISABLED / DRAFT",
            "category": "disabled",
            "published": False,
            "muted": False,
            "reason": (
                "The monitor is saved as a draft and is not active "
                "for normal alert notifications."
            )
        }

    if silenced:
        muted_scopes = format_silenced_scopes(silenced)

        return {
            "status": "ENABLED BUT MUTED",
            "category": "muted",
            "published": True,
            "muted": True,
            "reason": (
                f"Monitor notification is silenced for: "
                f"{muted_scopes}"
            )
        }

    if matching_downtimes:
        downtime_ids = get_matching_downtime_ids(
            matching_downtimes
        )

        if downtime_ids:
            downtime_details = ", ".join(downtime_ids)
            reason = (
                "The monitor is covered by matching downtime ID(s): "
                f"{downtime_details}"
            )
        else:
            reason = (
                "The monitor is covered by one or more matching "
                "downtimes."
            )

        return {
            "status": "ENABLED BUT IN DOWNTIME",
            "category": "downtime",
            "published": True,
            "muted": True,
            "reason": reason
        }

    return {
        "status": "ENABLED",
        "category": "enabled",
        "published": True,
        "muted": False,
        "reason": (
            "The monitor is published, and no monitor-level mute "
            "or matching downtime was detected."
        )
    }


def get_datadog_monitors():
    """
    Retrieve monitors from the Datadog Monitor API.
    """

    api_host = normalize_site(DD_SITE)
    monitor_url = f"https://{api_host}/api/v1/monitor"

    headers = {
        "Accept": "application/json",
        "DD-API-KEY": DD_API_KEY,
        "DD-APPLICATION-KEY": DD_APP_KEY
    }

    params = {
        # Request matching downtime details for each monitor.
        "with_downtimes": "true"
    }

    print("\nFetching monitors from Datadog...")

    try:
        response = requests.get(
            monitor_url,
            headers=headers,
            params=params,
            timeout=30
        )

        response.raise_for_status()

    except requests.exceptions.HTTPError as error:
        status_code = (
            error.response.status_code
            if error.response is not None
            else "Unknown"
        )

        print(
            f"\nERROR: Datadog API returned HTTP "
            f"status {status_code}."
        )

        if status_code == 401:
            print(
                "Verify DD_API_KEY and DD_APP_KEY in the .env file."
            )

        elif status_code == 403:
            print(
                "The application key may not have permission "
                "to read monitors."
            )

        elif status_code == 404:
            print(
                "Verify the DD_SITE value in the .env file."
            )

        else:
            print(f"Details: {error}")

        return []

    except requests.exceptions.Timeout:
        print(
            "\nERROR: The Datadog API request timed out."
        )
        return []

    except requests.exceptions.ConnectionError as error:
        print(
            "\nERROR: Unable to connect to the Datadog API."
        )
        print(f"Details: {error}")
        return []

    except requests.exceptions.RequestException as error:
        print(
            "\nERROR: Failed to retrieve Datadog monitors."
        )
        print(f"Details: {error}")
        return []

    try:
        monitors = response.json()
    except requests.exceptions.JSONDecodeError:
        print(
            "\nERROR: Datadog returned an invalid JSON response."
        )
        return []

    if not isinstance(monitors, list):
        print(
            "\nERROR: Unexpected Datadog API response format."
        )
        return []

    return monitors


def filter_newly_created_monitors(monitors, days):
    """
    Return monitors created within the specified number of days.
    """

    cutoff_time = (
        datetime.now(timezone.utc)
        - timedelta(days=days)
    )

    newly_created_monitors = []

    for monitor in monitors:
        created_value = monitor.get("created")
        created_time = parse_datadog_datetime(created_value)

        if not created_time:
            print(
                "\nWARNING: Unable to parse creation time for "
                f"monitor ID {monitor.get('id', 'Unknown')}: "
                f"{created_value}"
            )
            continue

        if created_time < cutoff_time:
            continue

        status_details = get_monitor_status(monitor)

        newly_created_monitors.append({
            "id": monitor.get("id", "Unknown"),
            "name": monitor.get(
                "name",
                "Unnamed monitor"
            ),
            "type": monitor.get(
                "type",
                "Unknown"
            ),
            "created": created_time,
            "created_display": created_value,
            "creator": get_creator(monitor),
            "draft_status": get_draft_status(monitor),
            "overall_state": (
                monitor.get("overall_state")
                or monitor.get("overallState")
                or "Unknown"
            ),
            "status": status_details["status"],
            "category": status_details["category"],
            "published": status_details["published"],
            "muted": status_details["muted"],
            "reason": status_details["reason"]
        })

    newly_created_monitors.sort(
        key=lambda item: item["created"],
        reverse=True
    )

    return newly_created_monitors


def print_monitors(monitors, days):
    """
    Print all newly created monitors and their interpreted statuses.
    """

    print(
        f"\nFound {len(monitors)} monitor(s) created "
        f"in the last {days} day(s)."
    )

    if not monitors:
        print("\nNo newly created monitors were found.")
        return

    for number, monitor in enumerate(monitors, start=1):
        print("\n" + "=" * 90)
        print(f"Monitor Number : {number}")
        print(f"Monitor ID     : {monitor['id']}")
        print(f"Name           : {monitor['name']}")
        print(f"Type           : {monitor['type']}")
        print(f"Created        : {monitor['created_display']}")
        print(f"Created By     : {monitor['creator']}")
        print(f"Draft Status   : {monitor['draft_status']}")
        print(f"Status         : {monitor['status']}")
        print(f"Overall State  : {monitor['overall_state']}")
        print(f"Reason         : {monitor['reason']}")

    print("\n" + "=" * 90)


def print_summary(monitors):
    """
    Print a status summary for all newly created monitors.
    """

    summary = {
        "enabled": 0,
        "muted": 0,
        "downtime": 0,
        "disabled": 0
    }

    for monitor in monitors:
        category = monitor.get("category")

        if category in summary:
            summary[category] += 1

    print("\nSummary")
    print("-" * 50)
    print(
        f"Enabled                    : "
        f"{summary['enabled']}"
    )
    print(
        f"Enabled but muted          : "
        f"{summary['muted']}"
    )
    print(
        f"Enabled but in downtime    : "
        f"{summary['downtime']}"
    )
    print(
        f"Disabled / draft           : "
        f"{summary['disabled']}"
    )
    print(
        f"Total                      : "
        f"{len(monitors)}"
    )


def print_status_help():
    """
    Print status interpretation and help information.
    """

    print("\nStatus Interpretation and Help")
    print("=" * 90)

    print("\n1. ENABLED")
    print(
        "   The monitor is published, and no monitor-level mute "
        "or matching downtime was detected."
    )

    print("\n2. ENABLED BUT MUTED")
    print(
        "   The monitor is published, but notifications are "
        "silenced for one or more scopes."
    )

    print("\n3. ENABLED BUT IN DOWNTIME")
    print(
        "   The monitor is published, but a matching Datadog "
        "downtime currently applies to it."
    )

    print("\n4. DISABLED / DRAFT")
    print(
        "   The monitor is saved as a draft and is not active "
        "for normal alert notifications."
    )

    print("\n5. OVERALL STATE")
    print(
        "   The current monitor evaluation result, such as OK, "
        "Alert, Warn, or No Data."
    )
    print(
        "   Overall State does not determine whether the monitor "
        "is enabled or disabled."
    )

    print("\n6. SECURITY")
    print(
        "   Keep DD_API_KEY and DD_APP_KEY in the .env file and "
        "do not commit the file to Git."
    )

    print("\n" + "=" * 90)


def main():
    """
    Main execution function.
    """

    print("=" * 90)
    print("Datadog Newly Created Monitor Status Checker")
    print("=" * 90)

    validate_environment_variables()

    days = ask_number_of_days()

    all_monitors = get_datadog_monitors()

    if not all_monitors:
        print(
            "\nNo monitor data was returned. Check the error "
            "messages above."
        )
        sys.exit(1)

    newly_created_monitors = filter_newly_created_monitors(
        all_monitors,
        days
    )

    print_monitors(
        newly_created_monitors,
        days
    )

    if newly_created_monitors:
        print_summary(newly_created_monitors)

    print_status_help()


if __name__ == "__main__":
    main()