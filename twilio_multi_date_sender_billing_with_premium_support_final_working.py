#!/usr/bin/env python3
"""Twilio multi-date SMS sender and billing summary.

For each UTC/GMT date in an inclusive date range, this script reports:

1. Daily SMS messages, segments, message-resource cost and unpriced messages.
2. Twilio Usage API final total price for each date.
3. Daily outbound SMS grouped by account and sender phone number.
4. Daily non-zero Twilio billing categories.
5. A final total-billing row after each date's detailed categories.
6. Monthly billing categories, including Premium Support charges.
7. CSV exports for all summaries and optional message-level details.

Important billing rule:
Twilio Usage API categories can overlap. Therefore, final daily billing is
taken from the Twilio 'totalprice' category and is not calculated by adding
all billing categories.

SSL:
- Uses Windows/system certificates through pip-system-certs.
- Supports a corporate CA certificate through TWILIO_CA_BUNDLE.
- Supports HTTPS_PROXY, HTTP_PROXY and NO_PROXY.
- Never disables SSL certificate verification.
"""

import csv
import os
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation

from dotenv import load_dotenv

load_dotenv()


# ===========================================================================
# WINDOWS / SYSTEM CERTIFICATE CONFIGURATION
# ===========================================================================

def configure_system_certificates():
    """Enable Windows/system certificate-store support."""
    try:
        from pip_system_certs.wrapt_requests import inject_truststore

        inject_truststore()
        print("SSL: Windows/system certificate store enabled.")
        return True

    except ImportError:
        print(
            "SSL notice: pip-system-certs is not installed.\n"
            "Install it with:\n"
            "python -m pip install --upgrade pip-system-certs",
            file=sys.stderr,
        )
        return False

    except Exception as exc:
        print(
            "SSL notice: Unable to initialize the Windows/system "
            f"certificate store: {exc}",
            file=sys.stderr,
        )
        return False


SYSTEM_CERTIFICATES_ENABLED = configure_system_certificates()


try:
    import requests

    from twilio.base.exceptions import TwilioRestException
    from twilio.http.http_client import TwilioHttpClient
    from twilio.rest import Client

except ImportError as exc:
    print(
        "Required Python packages are missing.\n\n"
        "Install them with:\n"
        "python -m pip install --upgrade "
        "twilio requests python-dotenv pip-system-certs",
        file=sys.stderr,
    )
    raise SystemExit(2) from exc


# ===========================================================================
# GENERAL FUNCTIONS
# ===========================================================================

def dec(value):
    """Safely convert a value to Decimal."""
    try:
        return Decimal(str(value or "0"))
    except (InvalidOperation, ValueError, TypeError):
        return Decimal("0")


def spend(value):
    """Return a positive billing value."""
    return abs(dec(value))


def read_boolean_environment_variable(name, default=True):
    """Read a Boolean environment variable."""
    default_text = "true" if default else "false"

    value = os.environ.get(
        name,
        default_text,
    ).strip().lower()

    return value in {
        "true",
        "1",
        "yes",
        "y",
        "on",
    }


def read_integer_environment_variable(
    name,
    default,
    allow_zero=False,
):
    """Read and validate an integer environment variable."""
    raw_value = os.environ.get(
        name,
        str(default),
    ).strip()

    try:
        value = int(raw_value)

        if allow_zero:
            if value < 0:
                raise ValueError
        elif value <= 0:
            raise ValueError

        return value

    except ValueError:
        print(
            f"Invalid {name}={raw_value!r}; "
            f"using default value {default}.",
            file=sys.stderr,
        )
        return default


def read_date(prompt, default=None):
    """Read a date in YYYY-MM-DD format."""
    while True:
        suffix = (
            f" [{default.isoformat()}]"
            if default
            else ""
        )

        value = input(
            f"{prompt}{suffix}: "
        ).strip()

        if not value and default:
            return default

        try:
            return datetime.strptime(
                value,
                "%Y-%m-%d",
            ).date()

        except ValueError:
            print(
                "Invalid date. Use YYYY-MM-DD, "
                "for example 2026-08-10."
            )


def date_range(start_date, end_date):
    """Generate every date in an inclusive date range."""
    current_date = start_date

    while current_date <= end_date:
        yield current_date
        current_date += timedelta(days=1)


def pct(current, previous):
    """Calculate percentage difference."""
    current = dec(current)
    previous = dec(previous)

    if previous == 0:
        return (
            "0.00%"
            if current == 0
            else "NEW"
        )

    percentage = (
        (current - previous)
        / abs(previous)
        * Decimal("100")
    )

    return f"{percentage:+.2f}%"


def table(headers, rows):
    """Display a formatted console table."""
    if not rows:
        print("No rows found.")
        return

    string_rows = [
        [str(value) for value in row]
        for row in rows
    ]

    widths = []

    for index, header in enumerate(headers):
        widths.append(
            max(
                len(header),
                max(
                    len(row[index])
                    for row in string_rows
                ),
            )
        )

    separator = (
        "+-"
        + "-+-".join(
            "-" * width
            for width in widths
        )
        + "-+"
    )

    print(separator)

    print(
        "| "
        + " | ".join(
            headers[index].ljust(widths[index])
            for index in range(len(headers))
        )
        + " |"
    )

    print(separator)

    for row in string_rows:
        print(
            "| "
            + " | ".join(
                row[index].ljust(widths[index])
                for index in range(len(headers))
            )
            + " |"
        )

    print(separator)


def write_csv(filename, rows, columns):
    """Write report rows to a UTF-8 CSV file."""
    with open(
        filename,
        "w",
        newline="",
        encoding="utf-8-sig",
    ) as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=columns,
        )

        writer.writeheader()

        for row in rows:
            output = {
                key: (
                    str(value)
                    if isinstance(value, Decimal)
                    else value
                )
                for key, value in row.items()
            }

            writer.writerow(
                {
                    column: output.get(column, "")
                    for column in columns
                }
            )


# ===========================================================================
# TWILIO HTTPS CLIENT
# ===========================================================================

def build_twilio_http_client():
    """Build a secure Twilio HTTP client."""
    timeout = read_integer_environment_variable(
        "TWILIO_HTTP_TIMEOUT",
        60,
    )

    max_retries = read_integer_environment_variable(
        "TWILIO_HTTP_MAX_RETRIES",
        3,
        allow_zero=True,
    )

    http_client = TwilioHttpClient(
        timeout=timeout,
        max_retries=max_retries,
    )

    if http_client.session is None:
        raise RuntimeError(
            "Twilio HTTP client did not create a Requests session."
        )

    http_client.session.trust_env = True

    ca_bundle = os.environ.get(
        "TWILIO_CA_BUNDLE",
        "",
    ).strip()

    if ca_bundle:
        ca_bundle = os.path.abspath(
            os.path.expanduser(
                os.path.expandvars(ca_bundle)
            )
        )

        if not os.path.isfile(ca_bundle):
            raise FileNotFoundError(
                "TWILIO_CA_BUNDLE certificate file "
                f"was not found: {ca_bundle}"
            )

        http_client.session.verify = ca_bundle
        os.environ["REQUESTS_CA_BUNDLE"] = ca_bundle

        print(
            f"SSL: Using corporate CA bundle: {ca_bundle}"
        )

    else:
        http_client.session.verify = True

        if SYSTEM_CERTIFICATES_ENABLED:
            print(
                "SSL: Using certificates trusted by Windows."
            )
        else:
            print(
                "SSL: Using Python's default trusted certificates."
            )

    proxy_value = (
        os.environ.get("HTTPS_PROXY", "").strip()
        or os.environ.get("https_proxy", "").strip()
    )

    if proxy_value:
        print(
            "Proxy: HTTPS proxy configuration detected."
        )

    return http_client


def create_twilio_client(
    username,
    password,
    account_sid=None,
):
    """Create a Twilio client with secure HTTPS transport."""
    http_client = build_twilio_http_client()

    if account_sid:
        return Client(
            username=username,
            password=password,
            account_sid=account_sid,
            http_client=http_client,
        )

    return Client(
        username=username,
        password=password,
        http_client=http_client,
    )


# ===========================================================================
# TWILIO ACCOUNT CLIENTS
# ===========================================================================

def account_clients(
    master_sid,
    auth_token,
    include_subaccounts,
):
    """Yield master account and active subaccount clients."""
    master_client = create_twilio_client(
        username=master_sid,
        password=auth_token,
    )

    yield (
        master_sid,
        "Master",
        master_client,
    )

    if not include_subaccounts:
        return

    print("Discovering active Twilio subaccounts...")

    accounts = master_client.api.v2010.accounts.stream(
        status="active",
        limit=1000,
    )

    for account in accounts:
        if account.sid == master_sid:
            continue

        account_name = (
            account.friendly_name
            or "Subaccount"
        )

        subaccount_client = create_twilio_client(
            username=master_sid,
            password=auth_token,
            account_sid=account.sid,
        )

        yield (
            account.sid,
            account_name,
            subaccount_client,
        )


# ===========================================================================
# MESSAGE COLLECTION
# ===========================================================================

def outbound_messages_for_day(client, report_date):
    """Retrieve outbound SMS records for one UTC date."""
    start_utc = datetime.combine(
        report_date,
        datetime.min.time(),
        tzinfo=timezone.utc,
    )

    end_utc = (
        start_utc
        + timedelta(days=1)
    )

    messages = client.messages.stream(
        date_sent_after=start_utc,
        date_sent_before=end_utc,
        limit=None,
    )

    fetched = 0
    retained = 0

    for message in messages:
        fetched += 1

        sent_time = (
            message.date_sent
            or message.date_created
        )

        if sent_time is None:
            continue

        if sent_time.tzinfo is None:
            sent_time = sent_time.replace(
                tzinfo=timezone.utc
            )

        sent_utc = sent_time.astimezone(
            timezone.utc
        )

        if not (
            start_utc
            <= sent_utc
            < end_utc
        ):
            continue

        direction = str(
            message.direction or ""
        ).strip().lower()

        if not direction.startswith("outbound"):
            continue

        sender = str(
            getattr(message, "from_", None)
            or "Unknown"
        ).strip()

        recipient = str(
            getattr(message, "to", None)
            or ""
        ).strip()

        if (
            sender.lower().startswith("whatsapp:")
            or recipient.lower().startswith("whatsapp:")
        ):
            continue

        retained += 1
        yield message

    print(
        f"    fetched={fetched}, "
        f"outbound SMS retained={retained}"
    )


def collect_messages(
    master_sid,
    auth_token,
    report_date,
    include_subaccounts,
):
    """Collect outbound SMS grouped by account and sender."""
    grouped = defaultdict(
        lambda: {
            "messages": 0,
            "segments": 0,
            "message_cost": Decimal("0"),
            "priced": 0,
            "unpriced": 0,
            "delivered": 0,
            "sent": 0,
            "undelivered": 0,
            "failed": 0,
            "other": 0,
            "currency": "N/A",
        }
    )

    details = []

    for account_sid, account_name, client in account_clients(
        master_sid,
        auth_token,
        include_subaccounts,
    ):
        print(
            f"  {report_date} | "
            f"{account_name} | "
            f"{account_sid}"
        )

        for message in outbound_messages_for_day(
            client,
            report_date,
        ):
            sender = str(
                getattr(message, "from_", None)
                or "Unknown"
            ).strip()

            key = (
                report_date.isoformat(),
                account_sid,
                account_name,
                sender,
            )

            row = grouped[key]

            segments = int(
                dec(message.num_segments)
            )

            status = str(
                message.status or "other"
            ).strip().lower()

            price = spend(message.price)

            row["messages"] += 1
            row["segments"] += segments

            if message.price is None:
                row["unpriced"] += 1
            else:
                row["priced"] += 1
                row["message_cost"] += price

            valid_statuses = {
                "delivered",
                "sent",
                "undelivered",
                "failed",
            }

            status_key = (
                status
                if status in valid_statuses
                else "other"
            )

            row[status_key] += 1

            if message.price_unit:
                row["currency"] = str(
                    message.price_unit
                ).upper()

            date_sent = (
                message.date_sent
                or message.date_created
            )

            if date_sent and date_sent.tzinfo is None:
                date_sent = date_sent.replace(
                    tzinfo=timezone.utc
                )

            if date_sent:
                date_sent = date_sent.astimezone(
                    timezone.utc
                ).isoformat()

            details.append(
                {
                    "date_utc": report_date.isoformat(),
                    "account_sid": account_sid,
                    "account_name": account_name,
                    "from_number": sender,
                    "to_number": str(
                        getattr(message, "to", None)
                        or ""
                    ),
                    "message_sid": str(
                        message.sid or ""
                    ),
                    "status": status,
                    "segments": segments,
                    "message_price": str(price),
                    "currency": str(
                        message.price_unit or ""
                    ).upper(),
                    "date_sent_utc": str(
                        date_sent or ""
                    ),
                    "messaging_service_sid": str(
                        message.messaging_service_sid
                        or ""
                    ),
                    "error_code": str(
                        message.error_code
                        or ""
                    ),
                }
            )

    sender_rows = []

    for key, values in grouped.items():
        (
            date_utc,
            account_sid,
            account_name,
            sender,
        ) = key

        sender_rows.append(
            {
                "date_utc": date_utc,
                "account_sid": account_sid,
                "account_name": account_name,
                "from_number": sender,
                **values,
            }
        )

    sender_rows.sort(
        key=lambda row: (
            row["date_utc"],
            -row["message_cost"],
            -row["segments"],
        )
    )

    return sender_rows, details


# ===========================================================================
# DAILY USAGE RECORDS
# ===========================================================================

def collect_usage(
    client,
    report_date,
    include_subaccounts,
):
    """Collect non-zero daily Twilio Usage API records."""
    records = client.usage.records.list(
        start_date=report_date,
        end_date=report_date,
        include_subaccounts=include_subaccounts,
        limit=1000,
    )

    rows = []

    for record in records:
        billing = spend(record.price)
        usage = dec(record.usage)
        count = dec(record.count)

        if (
            billing == 0
            and usage == 0
            and count == 0
        ):
            continue

        rows.append(
            {
                "date_utc": report_date.isoformat(),
                "category": str(
                    record.category or ""
                ),
                "description": str(
                    record.description or ""
                ),
                "count": str(
                    record.count or "0"
                ),
                "count_unit": str(
                    record.count_unit or ""
                ),
                "usage": str(
                    record.usage or "0"
                ),
                "usage_unit": str(
                    record.usage_unit or ""
                ),
                "billing": billing,
                "currency": str(
                    record.price_unit or ""
                ).upper(),
                "as_of_utc": str(
                    record.as_of or ""
                ),
            }
        )

    rows.sort(
        key=lambda row: row["billing"],
        reverse=True,
    )

    return rows


# ===========================================================================
# MONTHLY USAGE RECORDS
# ===========================================================================

def collect_monthly_usage(
    client,
    from_date,
    to_date,
    include_subaccounts,
):
    """Collect non-zero monthly Twilio Usage API records."""
    records = client.usage.records.monthly.list(
        start_date=from_date,
        end_date=to_date,
        include_subaccounts=include_subaccounts,
        limit=1000,
    )

    rows = []

    for record in records:
        billing = spend(record.price)
        usage = dec(record.usage)
        count = dec(record.count)

        if (
            billing == 0
            and usage == 0
            and count == 0
        ):
            continue

        category = str(
            record.category or ""
        )

        description = str(
            record.description or ""
        )

        searchable = (
            f"{category} {description}"
        ).lower()

        is_support = any(
            keyword in searchable
            for keyword in (
                "support",
                "premium support",
                "customer support",
            )
        )

        rows.append(
            {
                "month_start_utc": str(
                    record.start_date or ""
                ),
                "month_end_utc": str(
                    record.end_date or ""
                ),
                "billing_type": (
                    "Premium/Support"
                    if is_support
                    else "Other monthly usage"
                ),
                "category": category,
                "description": description,
                "count": str(
                    record.count or "0"
                ),
                "count_unit": str(
                    record.count_unit or ""
                ),
                "usage": str(
                    record.usage or "0"
                ),
                "usage_unit": str(
                    record.usage_unit or ""
                ),
                "billing": billing,
                "currency": str(
                    record.price_unit or ""
                ).upper(),
                "as_of_utc": str(
                    record.as_of or ""
                ),
            }
        )

    rows.sort(
        key=lambda row: (
            row["month_start_utc"],
            -row["billing"],
        )
    )

    return rows


# ===========================================================================
# SUMMARY FUNCTIONS
# ===========================================================================

def get_totalprice_record(usage_rows):
    """Return the authoritative totalprice record."""
    return next(
        (
            row
            for row in usage_rows
            if str(
                row.get("category", "")
            ).strip().lower() == "totalprice"
        ),
        None,
    )


def daily_summary(
    report_date,
    sender_rows,
    usage_rows,
):
    """Create one daily SMS and billing summary."""
    totalprice_record = get_totalprice_record(
        usage_rows
    )

    if totalprice_record:
        totalprice = totalprice_record["billing"]
        currency = (
            totalprice_record["currency"]
            or "N/A"
        )
    else:
        totalprice = Decimal("0")
        currency = "N/A"

    return {
        "date_utc": report_date.isoformat(),
        "active_senders": len(
            {
                (
                    row["account_sid"],
                    row["from_number"],
                )
                for row in sender_rows
            }
        ),
        "messages": sum(
            row["messages"]
            for row in sender_rows
        ),
        "segments": sum(
            row["segments"]
            for row in sender_rows
        ),
        "message_cost": sum(
            (
                row["message_cost"]
                for row in sender_rows
            ),
            Decimal("0"),
        ),
        "unpriced": sum(
            row["unpriced"]
            for row in sender_rows
        ),
        "totalprice": totalprice,
        "currency": currency,
        "sms_diff": "-",
        "sms_pct": "-",
        "billing_diff": "-",
        "billing_pct": "-",
    }


def add_daily_changes(rows):
    """Add day-over-day comparisons."""
    previous = None

    for row in rows:
        if previous:
            sms_difference = (
                row["messages"]
                - previous["messages"]
            )

            billing_difference = (
                row["totalprice"]
                - previous["totalprice"]
            )

            row["sms_diff"] = (
                f"{sms_difference:+,}"
            )

            row["sms_pct"] = pct(
                row["messages"],
                previous["messages"],
            )

            row["billing_diff"] = (
                f"{billing_difference:+.5f}"
            )

            row["billing_pct"] = pct(
                row["totalprice"],
                previous["totalprice"],
            )

        previous = row


def daily_total_billing_rows(
    usage_rows,
    requested_dates=None,
):
    """Create one final total-billing row for each date.

    Twilio billing categories overlap, so the final total is taken
    only from the Twilio 'totalprice' category.
    """
    records_by_date = defaultdict(list)

    for row in usage_rows:
        records_by_date[
            row["date_utc"]
        ].append(row)

    if requested_dates is None:
        date_values = sorted(
            records_by_date
        )
    else:
        date_values = [
            report_date.isoformat()
            for report_date in requested_dates
        ]

    totals = []

    for date_utc in date_values:
        date_records = records_by_date.get(
            date_utc,
            [],
        )

        totalprice_record = get_totalprice_record(
            date_records
        )

        if totalprice_record:
            total_billing = totalprice_record["billing"]
            currency = (
                totalprice_record["currency"]
                or "N/A"
            )
            total_status = "Twilio totalprice"
        else:
            total_billing = Decimal("0")
            currency = "N/A"
            total_status = "totalprice not returned"

        totals.append(
            {
                "date_utc": date_utc,
                "description": "Total Bill of the Day",
                "total_billing": total_billing,
                "currency": currency,
                "source": total_status,
            }
        )

    return totals


def billing_contributor_display_rows(
    usage_rows,
    requested_dates=None,
):
    """Build detailed billing rows with one total row after each date."""
    records_by_date = defaultdict(list)

    for row in usage_rows:
        records_by_date[
            row["date_utc"]
        ].append(row)

    if requested_dates is None:
        date_values = sorted(
            records_by_date
        )
    else:
        date_values = [
            report_date.isoformat()
            for report_date in requested_dates
        ]

    display_rows = []

    for date_utc in date_values:
        current_date_rows = records_by_date.get(
            date_utc,
            [],
        )

        # Display every non-zero billing contributor.
        for row in current_date_rows:
            display_rows.append(
                [
                    row["date_utc"],
                    row["category"],
                    row["description"],
                    (
                        f'{row["count"]} '
                        f'{row["count_unit"]}'
                    ).strip(),
                    (
                        f'{row["usage"]} '
                        f'{row["usage_unit"]}'
                    ).strip(),
                    (
                        f'{row["billing"]:.5f} '
                        f'{row["currency"]}'
                    ).strip(),
                ]
            )

        totalprice_record = get_totalprice_record(
            current_date_rows
        )

        if totalprice_record:
            total_billing = (
                totalprice_record["billing"]
            )

            total_currency = (
                totalprice_record["currency"]
                or "N/A"
            )
        else:
            total_billing = Decimal("0")
            total_currency = "N/A"

        # Final total row for the current date.
        display_rows.append(
            [
                date_utc,
                "DAILY-TOTAL",
                "FINAL TOTAL BILL OF THE DAY",
                "-",
                "-",
                (
                    f"{total_billing:.5f} "
                    f"{total_currency}"
                ),
            ]
        )

    return display_rows


# ===========================================================================
# SSL ERROR MESSAGE
# ===========================================================================

def print_ssl_error(exc):
    """Print clear SSL troubleshooting details."""
    print(
        "\nUnable to build the report because SSL "
        "certificate verification failed.",
        file=sys.stderr,
    )

    print(
        f"\nTechnical error:\n{exc}",
        file=sys.stderr,
    )

    print(
        "\nRecommended actions:\n\n"
        "1. Install pip-system-certs using the same Python:\n\n"
        "   python -m pip install --upgrade pip-system-certs\n\n"
        "2. Verify the corporate root certificate is installed "
        "in the Windows Trusted Root Certification Authorities.\n\n"
        "3. Alternatively, export the corporate root certificate "
        "as PEM and configure:\n\n"
        "   TWILIO_CA_BUNDLE=C:\\Certificates\\corporate-root-ca.pem\n\n"
        "4. Configure HTTPS_PROXY if the corporate network "
        "requires an HTTPS proxy.\n\n"
        "5. Do not use verify=False.",
        file=sys.stderr,
    )


# ===========================================================================
# MAIN
# ===========================================================================

def main():
    """Run the Twilio SMS and billing report."""
    master_sid = os.environ.get(
        "TWILIO_ACCOUNT_SID",
        "",
    ).strip()

    auth_token = os.environ.get(
        "TWILIO_AUTH_TOKEN",
        "",
    ).strip()

    if not master_sid or not auth_token:
        print(
            "Set TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN "
            "in the environment or .env file.",
            file=sys.stderr,
        )
        return 2

    if not master_sid.startswith("AC"):
        print(
            "TWILIO_ACCOUNT_SID appears invalid. "
            "A Twilio Account SID normally begins with AC.",
            file=sys.stderr,
        )
        return 2

    today_utc = datetime.now(
        timezone.utc
    ).date()

    yesterday_utc = (
        today_utc
        - timedelta(days=1)
    )

    print(
        "\nEnter an inclusive UTC/GMT date range."
    )

    from_date = read_date(
        "From Date YYYY-MM-DD",
        default=yesterday_utc,
    )

    to_date = read_date(
        "To Date YYYY-MM-DD",
        default=yesterday_utc,
    )

    if from_date > to_date:
        print(
            "From Date cannot be after To Date.",
            file=sys.stderr,
        )
        return 2

    if to_date > today_utc:
        print(
            f"To Date cannot be later than "
            f"{today_utc} UTC.",
            file=sys.stderr,
        )
        return 2

    inclusive_days = (
        to_date - from_date
    ).days + 1

    if inclusive_days > 31:
        print(
            "This detailed report is limited to "
            "31 inclusive days per run.",
            file=sys.stderr,
        )
        return 2

    include_subaccounts = (
        read_boolean_environment_variable(
            "TWILIO_INCLUDE_SUBACCOUNTS",
            True,
        )
    )

    export_details = (
        read_boolean_environment_variable(
            "TWILIO_EXPORT_MESSAGE_DETAILS",
            True,
        )
    )

    requested_dates = list(
        date_range(
            from_date,
            to_date,
        )
    )

    print("\nREPORT CONFIGURATION")
    print(f"From date UTC       : {from_date}")
    print(f"To date UTC         : {to_date}")
    print(f"Inclusive days      : {inclusive_days}")
    print(f"Include subaccounts : {include_subaccounts}")
    print(f"Export details      : {export_details}")

    try:
        master_client = create_twilio_client(
            username=master_sid,
            password=auth_token,
        )

    except Exception as exc:
        print(
            "Unable to configure the Twilio HTTPS client: "
            f"{type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return 2

    all_daily = []
    all_senders = []
    all_usage = []
    all_monthly_usage = []
    all_details = []

    try:
        # Use full calendar-month boundaries so monthly support
        # charges are not missed for partial date selections.
        month_query_start = from_date.replace(
            day=1
        )

        next_month = (
            to_date.replace(day=28)
            + timedelta(days=4)
        ).replace(day=1)

        month_query_end = (
            next_month
            - timedelta(days=1)
        )

        print(
            "\nCollecting monthly billing records "
            f"from {month_query_start} "
            f"through {month_query_end}..."
        )

        all_monthly_usage = collect_monthly_usage(
            master_client,
            month_query_start,
            month_query_end,
            include_subaccounts,
        )

        for report_date in requested_dates:
            print(
                f"\nCollecting Twilio data for "
                f"{report_date} UTC..."
            )

            sender_rows, details = collect_messages(
                master_sid,
                auth_token,
                report_date,
                include_subaccounts,
            )

            usage_rows = collect_usage(
                master_client,
                report_date,
                include_subaccounts,
            )

            all_daily.append(
                daily_summary(
                    report_date,
                    sender_rows,
                    usage_rows,
                )
            )

            all_senders.extend(
                sender_rows
            )

            all_usage.extend(
                usage_rows
            )

            all_details.extend(
                details
            )

    except TwilioRestException as exc:
        print(
            f"\nTwilio API error {exc.status}: "
            f"{exc.msg}",
            file=sys.stderr,
        )

        if getattr(exc, "code", None):
            print(
                f"Twilio error code: {exc.code}",
                file=sys.stderr,
            )

        return 1

    except requests.exceptions.SSLError as exc:
        print_ssl_error(exc)
        return 1

    except requests.exceptions.ProxyError as exc:
        print(
            "\nUnable to connect through the configured proxy.",
            file=sys.stderr,
        )

        print(
            f"Technical error:\n{exc}",
            file=sys.stderr,
        )

        print(
            "Check HTTPS_PROXY, HTTP_PROXY and NO_PROXY.",
            file=sys.stderr,
        )

        return 1

    except requests.exceptions.Timeout as exc:
        print(
            "\nThe Twilio API request timed out.",
            file=sys.stderr,
        )

        print(
            f"Technical error:\n{exc}",
            file=sys.stderr,
        )

        return 1

    except requests.exceptions.ConnectionError as exc:
        error_text = str(exc).lower()

        if any(
            error in error_text
            for error in (
                "certificate_verify_failed",
                "certificate verify failed",
                "self-signed certificate",
                "self signed certificate",
            )
        ):
            print_ssl_error(exc)
        else:
            print(
                "\nUnable to connect to the Twilio API.",
                file=sys.stderr,
            )

            print(
                f"Technical error:\n{exc}",
                file=sys.stderr,
            )

        return 1

    except Exception as exc:
        error_text = str(exc).lower()

        if any(
            error in error_text
            for error in (
                "certificate_verify_failed",
                "certificate verify failed",
                "self-signed certificate",
                "self signed certificate",
            )
        ):
            print_ssl_error(exc)
        else:
            print(
                "\nUnable to build the report: "
                f"{type(exc).__name__}: {exc}",
                file=sys.stderr,
            )

        return 1

    # Add SMS and bill day-over-day calculations.
    add_daily_changes(all_daily)

    # Create one authoritative daily-total record per date.
    all_daily_billing_totals = daily_total_billing_rows(
        all_usage,
        requested_dates,
    )

    # =======================================================================
    # TABLE 1: DAILY SMS AND TOTAL BILLING SUMMARY
    # =======================================================================

    print(
        "\nDAILY SMS AND TOTAL BILLING SUMMARY\n"
    )

    table(
        [
            "UTC Date",
            "Senders",
            "Messages",
            "Segments",
            "Message Cost",
            "Unpriced",
            "Totalprice",
            "SMS Diff",
            "SMS %",
            "Bill Diff",
            "Bill %",
        ],
        [
            [
                row["date_utc"],
                row["active_senders"],
                f'{row["messages"]:,}',
                f'{row["segments"]:,}',
                f'{row["message_cost"]:.5f}',
                row["unpriced"],
                (
                    f'{row["totalprice"]:.5f} '
                    f'{row["currency"]}'
                ),
                row["sms_diff"],
                row["sms_pct"],
                row["billing_diff"],
                row["billing_pct"],
            ]
            for row in all_daily
        ],
    )

    # =======================================================================
    # NEW TABLE: DATE-WISE FINAL TOTAL BILLING
    # =======================================================================

    print(
        "\nDATE-WISE FINAL TOTAL BILLING\n"
    )

    table(
        [
            "UTC Date",
            "Description",
            "Total Bill",
            "Source",
        ],
        [
            [
                row["date_utc"],
                row["description"],
                (
                    f'{row["total_billing"]:.5f} '
                    f'{row["currency"]}'
                ),
                row["source"],
            ]
            for row in all_daily_billing_totals
        ],
    )

    print(
        "\nNote: Total Bill uses Twilio's totalprice category. "
        "Detailed categories are not added because several "
        "Twilio Usage categories overlap."
    )

    # =======================================================================
    # TABLE 2: SENDER PHONE NUMBER SUMMARY
    # =======================================================================

    print(
        "\nDATE-WISE SENDING PHONE NUMBER SUMMARY\n"
    )

    table(
        [
            "UTC Date",
            "Account",
            "From Number",
            "Messages",
            "Segments",
            "Cost",
            "Unpriced",
            "Delivered",
            "Undelivered",
            "Failed",
        ],
        [
            [
                row["date_utc"],
                row["account_name"],
                row["from_number"],
                f'{row["messages"]:,}',
                f'{row["segments"]:,}',
                (
                    f'{row["message_cost"]:.5f} '
                    f'{row["currency"]}'
                ),
                row["unpriced"],
                row["delivered"],
                row["undelivered"],
                row["failed"],
            ]
            for row in all_senders
        ],
    )

    # =======================================================================
    # TABLE 3: DETAILED BILLING WITH TOTAL AFTER EACH DATE
    # =======================================================================

    print(
        "\nDATE-WISE NON-ZERO BILLING CONTRIBUTORS\n"
    )

    billing_display_rows = billing_contributor_display_rows(
        all_usage,
        requested_dates,
    )

    table(
        [
            "UTC Date",
            "Category",
            "Description",
            "Count",
            "Usage",
            "Billing",
        ],
        billing_display_rows,
    )

    print(
        "\nNote: Each FINAL TOTAL BILL OF THE DAY row "
        "uses the corresponding Twilio totalprice record."
    )

    # =======================================================================
    # TABLE 4: MONTHLY BILLING
    # =======================================================================

    print(
        "\nMONTHLY BILLING CONTRIBUTORS, "
        "INCLUDING PREMIUM SUPPORT\n"
    )

    support_rows = [
        row
        for row in all_monthly_usage
        if row["billing_type"] == "Premium/Support"
    ]

    if support_rows:
        support_total = sum(
            (
                row["billing"]
                for row in support_rows
            ),
            Decimal("0"),
        )

        support_currency = next(
            (
                row["currency"]
                for row in support_rows
                if row["currency"]
            ),
            "N/A",
        )

        print(
            "Premium/Support total found: "
            f"{support_total:.5f} "
            f"{support_currency}\n"
        )

    else:
        print(
            "No support-plan record was returned by Twilio "
            "for the selected month(s).\n"
        )

    table(
        [
            "Month Start",
            "Month End",
            "Type",
            "Category",
            "Description",
            "Billing",
        ],
        [
            [
                row["month_start_utc"],
                row["month_end_utc"],
                row["billing_type"],
                row["category"],
                row["description"],
                (
                    f'{row["billing"]:.5f} '
                    f'{row["currency"]}'
                ),
            ]
            for row in all_monthly_usage
        ],
    )

    # =======================================================================
    # CSV EXPORTS
    # =======================================================================

    prefix = (
        f"twilio_{from_date}_to_{to_date}"
    )

    daily_file = (
        f"{prefix}_daily_summary.csv"
    )

    daily_total_billing_file = (
        f"{prefix}_daily_total_billing.csv"
    )

    sender_file = (
        f"{prefix}_sender_summary.csv"
    )

    billing_file = (
        f"{prefix}_billing_categories.csv"
    )

    monthly_file = (
        f"{prefix}_monthly_billing_including_support.csv"
    )

    detail_file = (
        f"{prefix}_message_details.csv"
    )

    write_csv(
        daily_file,
        all_daily,
        [
            "date_utc",
            "active_senders",
            "messages",
            "segments",
            "message_cost",
            "unpriced",
            "totalprice",
            "currency",
            "sms_diff",
            "sms_pct",
            "billing_diff",
            "billing_pct",
        ],
    )

    write_csv(
        daily_total_billing_file,
        all_daily_billing_totals,
        [
            "date_utc",
            "description",
            "total_billing",
            "currency",
            "source",
        ],
    )

    write_csv(
        sender_file,
        all_senders,
        [
            "date_utc",
            "account_sid",
            "account_name",
            "from_number",
            "messages",
            "segments",
            "message_cost",
            "currency",
            "priced",
            "unpriced",
            "delivered",
            "sent",
            "undelivered",
            "failed",
            "other",
        ],
    )

    write_csv(
        billing_file,
        all_usage,
        [
            "date_utc",
            "category",
            "description",
            "count",
            "count_unit",
            "usage",
            "usage_unit",
            "billing",
            "currency",
            "as_of_utc",
        ],
    )

    write_csv(
        monthly_file,
        all_monthly_usage,
        [
            "month_start_utc",
            "month_end_utc",
            "billing_type",
            "category",
            "description",
            "count",
            "count_unit",
            "usage",
            "usage_unit",
            "billing",
            "currency",
            "as_of_utc",
        ],
    )

    if export_details:
        write_csv(
            detail_file,
            all_details,
            [
                "date_utc",
                "account_sid",
                "account_name",
                "from_number",
                "to_number",
                "message_sid",
                "status",
                "segments",
                "message_price",
                "currency",
                "date_sent_utc",
                "messaging_service_sid",
                "error_code",
            ],
        )

    print("\nCSV FILES CREATED")

    print(
        os.path.abspath(daily_file)
    )

    print(
        os.path.abspath(
            daily_total_billing_file
        )
    )

    print(
        os.path.abspath(sender_file)
    )

    print(
        os.path.abspath(billing_file)
    )

    print(
        os.path.abspath(monthly_file)
    )

    if export_details:
        print(
            os.path.abspath(detail_file)
        )

    total_unpriced = sum(
        row["unpriced"]
        for row in all_daily
    )

    if total_unpriced > 0:
        print(
            "\nWARNING: Some messages do not yet "
            "have complete pricing."
        )

        print(
            f"Unpriced messages: {total_unpriced:,}"
        )

        print(
            "Rerun the report later because Twilio "
            "message pricing may still be processing."
        )
    else:
        print(
            "\nAll reported messages have pricing information."
        )

    print("\nReport completed successfully.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())