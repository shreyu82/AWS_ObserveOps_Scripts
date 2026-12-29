#!/usr/bin/env python3

import os
import sys
import time
from pathlib import Path
from typing import Any

import requests

try:
    from dotenv import load_dotenv
except ImportError:
    print("ERROR: python-dotenv is not installed.")
    print("Install it using:")
    print("python -m pip install python-dotenv requests")
    sys.exit(1)


# ============================================================
# LOAD .ENV FROM THE SAME DIRECTORY AS THE SCRIPT
# ============================================================

SCRIPT_DIR = Path(__file__).resolve().parent
ENV_FILE = SCRIPT_DIR / ".env"

if not ENV_FILE.exists():
    print(f"ERROR: .env file not found: {ENV_FILE}")
    print("Ensure the filename is exactly .env, not .env.txt")
    sys.exit(1)

load_dotenv(dotenv_path=ENV_FILE, override=True)


# ============================================================
# CONFIGURATION
# ============================================================

DD_API_KEY = os.getenv("DD_API_KEY", "").strip()
DD_APP_KEY = os.getenv("DD_APP_KEY", "").strip()
DD_SITE = os.getenv("DD_SITE", "datadoghq.com").strip()

WEBHOOK_TO_CHECK = os.getenv(
    "DD_WEBHOOK",
    "@webhook-Datadog_jira_integration",
).strip()

PAGE_SIZE = int(os.getenv("DD_PAGE_SIZE", "1000"))
REQUEST_TIMEOUT = int(os.getenv("DD_REQUEST_TIMEOUT", "60"))

# Set this to True to print the complete message of every monitor.
PRINT_ALL_MESSAGES = (
    os.getenv("DD_PRINT_ALL_MESSAGES", "false").strip().lower()
    in {"true", "1", "yes", "y"}
)


# ============================================================
# VALIDATE CONFIGURATION
# ============================================================

def validate_configuration() -> None:
    missing = []

    if not DD_API_KEY:
        missing.append("DD_API_KEY")

    if not DD_APP_KEY:
        missing.append("DD_APP_KEY")

    print("=" * 100)
    print("DATADOG CONFIGURATION")
    print("=" * 100)
    print(f"Script location       : {SCRIPT_DIR}")
    print(f".env location         : {ENV_FILE}")
    print(f"DD_API_KEY loaded     : {'YES' if DD_API_KEY else 'NO'}")
    print(f"DD_APP_KEY loaded     : {'YES' if DD_APP_KEY else 'NO'}")
    print(f"DD_SITE               : {DD_SITE}")
    print(f"Webhook               : {WEBHOOK_TO_CHECK}")
    print(f"Print all messages    : {PRINT_ALL_MESSAGES}")
    print("=" * 100)

    if missing:
        print(
            "ERROR: Missing variable(s) in .env: "
            + ", ".join(missing),
            file=sys.stderr,
        )
        sys.exit(1)


# ============================================================
# CREATE DATADOG API URL
# ============================================================

def get_api_base_url() -> str:
    site = DD_SITE.strip().rstrip("/")

    site = site.removeprefix("https://")
    site = site.removeprefix("http://")

    if site.startswith("api."):
        return f"https://{site}"

    return f"https://api.{site}"


# ============================================================
# CREATE SESSION
# ============================================================

def create_session() -> requests.Session:
    session = requests.Session()

    session.headers.update(
        {
            "DD-API-KEY": DD_API_KEY,
            "DD-APPLICATION-KEY": DD_APP_KEY,
            "Accept": "application/json",
            "User-Agent": "datadog-webhook-checker/3.0",
        }
    )

    return session


# ============================================================
# DATADOG API REQUEST WITH RETRY
# ============================================================

def api_get(
    session: requests.Session,
    url: str,
    params: dict[str, Any],
    max_retries: int = 5,
) -> requests.Response:

    for attempt in range(1, max_retries + 1):
        try:
            response = session.get(
                url,
                params=params,
                timeout=REQUEST_TIMEOUT,
            )
        except requests.RequestException as error:
            if attempt == max_retries:
                raise RuntimeError(
                    f"Datadog API connection failed: {error}"
                ) from error

            wait_seconds = min(2 ** attempt, 30)

            print(
                f"Connection error. Retrying in "
                f"{wait_seconds} second(s)..."
            )

            time.sleep(wait_seconds)
            continue

        if response.status_code == 200:
            return response

        if response.status_code in {401, 403}:
            raise RuntimeError(
                f"Authentication/authorization failed. "
                f"HTTP {response.status_code}: {response.text}\n"
                "Verify the API key, application key, Datadog site, "
                "and monitors_read permission."
            )

        if response.status_code == 429 or response.status_code >= 500:
            if attempt == max_retries:
                raise RuntimeError(
                    f"Datadog API failed with HTTP "
                    f"{response.status_code}: {response.text}"
                )

            retry_after = response.headers.get("Retry-After", "")

            if retry_after.isdigit():
                wait_seconds = int(retry_after)
            else:
                wait_seconds = min(2 ** attempt, 30)

            print(
                f"HTTP {response.status_code}. Retrying in "
                f"{wait_seconds} second(s)..."
            )

            time.sleep(wait_seconds)
            continue

        raise RuntimeError(
            f"Datadog API returned HTTP "
            f"{response.status_code}: {response.text}"
        )

    raise RuntimeError("Datadog API request failed.")


# ============================================================
# FETCH ALL MONITORS
# ============================================================

def fetch_all_monitors(
    session: requests.Session,
) -> list[dict[str, Any]]:

    api_url = f"{get_api_base_url()}/api/v1/monitor"

    all_monitors: list[dict[str, Any]] = []
    seen_monitor_ids: set[int] = set()

    id_offset = 0
    request_number = 1

    print()
    print(f"API endpoint: {api_url}")
    print("Fetching monitors from Datadog...")
    print()

    while True:
        params = {
            "id_offset": id_offset,
            "page_size": PAGE_SIZE,
        }

        response = api_get(
            session=session,
            url=api_url,
            params=params,
        )

        try:
            monitors = response.json()
        except ValueError as error:
            raise RuntimeError(
                "Datadog returned an invalid JSON response."
            ) from error

        if not isinstance(monitors, list):
            raise RuntimeError(
                "Unexpected API response. Expected a monitor list."
            )

        print(
            f"Request {request_number}: "
            f"received {len(monitors)} monitor(s)"
        )

        if not monitors:
            break

        new_monitors = []

        for monitor in monitors:
            monitor_id = monitor.get("id")

            if monitor_id is None:
                continue

            if monitor_id not in seen_monitor_ids:
                seen_monitor_ids.add(monitor_id)
                new_monitors.append(monitor)

        if not new_monitors:
            break

        all_monitors.extend(new_monitors)

        valid_ids = [
            monitor.get("id")
            for monitor in new_monitors
            if isinstance(monitor.get("id"), int)
        ]

        if not valid_ids:
            break

        last_monitor_id = max(valid_ids)

        if last_monitor_id <= id_offset:
            break

        id_offset = last_monitor_id
        request_number += 1

        if len(monitors) < PAGE_SIZE:
            break

    return all_monitors


# ============================================================
# NORMALIZE TEXT
# ============================================================

def normalize_text(value: str) -> str:
    """
    Normalize text to handle:
    - Uppercase/lowercase differences
    - Extra spaces
    - New lines
    - HTML encoding
    """

    normalized = value.casefold()
    normalized = normalized.replace("\r", "")
    normalized = normalized.replace("\n", " ")
    normalized = normalized.replace("&commat;", "@")
    normalized = normalized.replace("&#64;", "@")
    normalized = " ".join(normalized.split())

    return normalized


def webhook_exists(message: str) -> bool:
    normalized_message = normalize_text(message)
    normalized_webhook = normalize_text(WEBHOOK_TO_CHECK)

    return normalized_webhook in normalized_message


# ============================================================
# PRINT MONITOR INFORMATION
# ============================================================

def print_monitor_status(
    number: int,
    monitor: dict[str, Any],
    found: bool,
) -> None:

    monitor_id = monitor.get("id", "Unknown")
    monitor_name = monitor.get("name") or "Unnamed monitor"
    monitor_type = monitor.get("type") or "Unknown"
    monitor_state = monitor.get("overall_state") or "Unknown"
    message = monitor.get("message") or ""

    status = "FOUND" if found else "MISSING"

    print()
    print("-" * 100)
    print(f"Monitor Number : {number}")
    print(f"Status         : {status}")
    print(f"Monitor ID     : {monitor_id}")
    print(f"Monitor Name   : {monitor_name}")
    print(f"Monitor Type   : {monitor_type}")
    print(f"Monitor State  : {monitor_state}")
    print(f"Message Length : {len(message)} characters")

    if found or PRINT_ALL_MESSAGES:
        print("-" * 100)
        print("MESSAGE TEMPLATE")
        print("-" * 100)

        if message.strip():
            print(message)
        else:
            print("[EMPTY MESSAGE]")


# ============================================================
# MAIN
# ============================================================

def main() -> int:
    validate_configuration()

    session = create_session()

    try:
        monitors = fetch_all_monitors(session)
    except RuntimeError as error:
        print()
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    finally:
        session.close()

    print()
    print("=" * 100)
    print(f"TOTAL MONITORS RETRIEVED: {len(monitors)}")
    print("=" * 100)

    if not monitors:
        print()
        print("No monitors were returned by the Datadog API.")
        print()
        print("Possible causes:")
        print("1. DD_SITE is incorrect.")
        print("2. Application key does not have monitors_read permission.")
        print("3. API and application keys belong to different organizations.")
        return 1

    matching_monitors = []
    missing_monitors = []
    empty_message_monitors = []

    for number, monitor in enumerate(monitors, start=1):
        message = str(monitor.get("message") or "")

        if not message.strip():
            empty_message_monitors.append(monitor)

        found = webhook_exists(message)

        if found:
            matching_monitors.append(monitor)
        else:
            missing_monitors.append(monitor)

        # This prints every monitor even when the webhook is missing.
        print_monitor_status(
            number=number,
            monitor=monitor,
            found=found,
        )

    print()
    print("=" * 100)
    print("FINAL VALIDATION SUMMARY")
    print("=" * 100)
    print(f"Webhook searched        : {WEBHOOK_TO_CHECK}")
    print(f"Total monitors          : {len(monitors)}")
    print(f"Webhook found           : {len(matching_monitors)}")
    print(f"Webhook missing         : {len(missing_monitors)}")
    print(f"Empty monitor messages  : {len(empty_message_monitors)}")
    print("=" * 100)

    if matching_monitors:
        print()
        print("MONITORS CONTAINING THE WEBHOOK")
        print("-" * 100)

        for monitor in matching_monitors:
            print(
                f"[FOUND] ID={monitor.get('id')} | "
                f"Name={monitor.get('name')}"
            )
    else:
        print()
        print("WARNING: No monitor contains the exact configured webhook.")
        print(f"Configured webhook: {WEBHOOK_TO_CHECK}")
        print()
        print("Set DD_PRINT_ALL_MESSAGES=true in .env to inspect every message.")

    print()
    print("MONITORS MISSING THE WEBHOOK")
    print("-" * 100)

    for monitor in missing_monitors:
        print(
            f"[MISSING] ID={monitor.get('id')} | "
            f"Name={monitor.get('name')}"
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())