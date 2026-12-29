#!/usr/bin/env python3
"""Twilio multi-date SMS sender and billing summary.

For each UTC/GMT date in an inclusive date range, this script reports:
1. Daily total SMS messages, segments, message-resource cost, unpriced messages,
   Twilio Usage API totalprice, and day-over-day changes.
2. Daily outbound SMS grouped by account and From phone number.
3. Daily non-zero Twilio Usage API billing categories.
4. CSV exports for all three summaries and optional message-level details.
"""

import csv
import os
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from dotenv import load_dotenv
load_dotenv()

try:
    from twilio.rest import Client
    from twilio.base.exceptions import TwilioRestException
except ImportError:
    print("Install dependency with: pip install twilio", file=sys.stderr)
    raise SystemExit(2)


def dec(value):
    try:
        return Decimal(str(value or "0"))
    except (InvalidOperation, ValueError, TypeError):
        return Decimal("0")


def spend(value):
    return abs(dec(value))


def read_date(prompt, default=None):
    while True:
        suffix = f" [{default.isoformat()}]" if default else ""
        value = input(f"{prompt}{suffix}: ").strip()
        if not value and default:
            return default
        try:
            return datetime.strptime(value, "%Y-%m-%d").date()
        except ValueError:
            print("Invalid date. Use YYYY-MM-DD, for example 2026-08-10.")


def date_range(start_date, end_date):
    current = start_date
    while current <= end_date:
        yield current
        current += timedelta(days=1)


def table(headers, rows):
    if not rows:
        print("No rows found.")
        return
    values = [[str(value) for value in row] for row in rows]
    widths = [max(len(headers[i]), *(len(row[i]) for row in values)) for i in range(len(headers))]
    line = "+-" + "-+-".join("-" * width for width in widths) + "-+"
    print(line)
    print("| " + " | ".join(headers[i].ljust(widths[i]) for i in range(len(headers))) + " |")
    print(line)
    for row in values:
        print("| " + " | ".join(row[i].ljust(widths[i]) for i in range(len(headers))) + " |")
    print(line)


def pct(current, previous):
    current = dec(current)
    previous = dec(previous)
    if previous == 0:
        return "0.00%" if current == 0 else "NEW"
    return f"{((current - previous) / abs(previous) * Decimal('100')):+.2f}%"


def account_clients(master_sid, auth_token, include_subaccounts):
    master = Client(master_sid, auth_token)
    yield master_sid, "Master", master
    if not include_subaccounts:
        return
    for account in master.api.v2010.accounts.list(status="active", limit=1000):
        if account.sid == master_sid:
            continue
        yield (
            account.sid,
            account.friendly_name or "Subaccount",
            Client(master_sid, auth_token, account_sid=account.sid),
        )


def outbound_messages_for_day(client, report_date):
    start_utc = datetime.combine(report_date, datetime.min.time(), tzinfo=timezone.utc)
    end_utc = start_utc + timedelta(days=1)
    messages = client.messages.stream(
        date_sent_after=start_utc,
        date_sent_before=end_utc,
        limit=None,
    )
    fetched = 0
    retained = 0
    for message in messages:
        fetched += 1
        sent = message.date_sent or message.date_created
        if sent is None:
            continue
        if sent.tzinfo is None:
            sent = sent.replace(tzinfo=timezone.utc)
        sent_utc = sent.astimezone(timezone.utc)
        if not (start_utc <= sent_utc < end_utc):
            continue
        direction = str(message.direction or "").strip().lower()
        if not direction.startswith("outbound"):
            continue
        sender = str(getattr(message, "from_", None) or "Unknown").strip()
        recipient = str(getattr(message, "to", None) or "").strip()
        if sender.lower().startswith("whatsapp:") or recipient.lower().startswith("whatsapp:"):
            continue
        retained += 1
        yield message
    print(f"    fetched={fetched}, outbound SMS retained={retained}")


def collect_messages(master_sid, auth_token, report_date, include_subaccounts):
    grouped = defaultdict(lambda: {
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
    })
    details = []

    for account_sid, account_name, client in account_clients(
        master_sid, auth_token, include_subaccounts
    ):
        print(f"  {report_date} | {account_name} | {account_sid}")
        for message in outbound_messages_for_day(client, report_date):
            sender = str(getattr(message, "from_", None) or "Unknown").strip()
            key = (report_date.isoformat(), account_sid, account_name, sender)
            row = grouped[key]
            segments = int(dec(message.num_segments))
            status = str(message.status or "other").strip().lower()
            price = spend(message.price)

            row["messages"] += 1
            row["segments"] += segments
            if message.price is None:
                row["unpriced"] += 1
            else:
                row["priced"] += 1
                row["message_cost"] += price
            status_key = status if status in {"delivered", "sent", "undelivered", "failed"} else "other"
            row[status_key] += 1
            if message.price_unit:
                row["currency"] = str(message.price_unit).upper()

            details.append({
                "date_utc": report_date.isoformat(),
                "account_sid": account_sid,
                "account_name": account_name,
                "from_number": sender,
                "to_number": str(getattr(message, "to", None) or ""),
                "message_sid": str(message.sid),
                "status": status,
                "segments": segments,
                "message_price": str(price),
                "currency": str(message.price_unit or "").upper(),
                "date_sent_utc": str(message.date_sent or ""),
                "messaging_service_sid": str(message.messaging_service_sid or ""),
                "error_code": str(message.error_code or ""),
            })

    sender_rows = []
    for (date_utc, account_sid, account_name, sender), values in grouped.items():
        sender_rows.append({
            "date_utc": date_utc,
            "account_sid": account_sid,
            "account_name": account_name,
            "from_number": sender,
            **values,
        })
    sender_rows.sort(key=lambda row: (row["date_utc"], -row["message_cost"], -row["segments"]))
    return sender_rows, details


def collect_usage(client, report_date, include_subaccounts):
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
        if billing == 0 and usage == 0 and count == 0:
            continue
        rows.append({
            "date_utc": report_date.isoformat(),
            "category": str(record.category or ""),
            "description": str(record.description or ""),
            "count": str(record.count or "0"),
            "count_unit": str(record.count_unit or ""),
            "usage": str(record.usage or "0"),
            "usage_unit": str(record.usage_unit or ""),
            "billing": billing,
            "currency": str(record.price_unit or "").upper(),
            "as_of_utc": str(record.as_of or ""),
        })
    rows.sort(key=lambda row: row["billing"], reverse=True)
    return rows


def daily_summary(report_date, sender_rows, usage_rows):
    totalprice = next(
        (row["billing"] for row in usage_rows if row["category"] == "totalprice"),
        Decimal("0"),
    )
    currency = next(
        (row["currency"] for row in usage_rows if row["category"] == "totalprice"),
        "N/A",
    )
    return {
        "date_utc": report_date.isoformat(),
        "messages": sum(row["messages"] for row in sender_rows),
        "segments": sum(row["segments"] for row in sender_rows),
        "message_cost": sum((row["message_cost"] for row in sender_rows), Decimal("0")),
        "unpriced": sum(row["unpriced"] for row in sender_rows),
        "active_senders": len({(row["account_sid"], row["from_number"]) for row in sender_rows}),
        "totalprice": totalprice,
        "currency": currency,
        "sms_diff": "-",
        "sms_pct": "-",
        "billing_diff": "-",
        "billing_pct": "-",
    }


def add_daily_changes(rows):
    previous = None
    for row in rows:
        if previous:
            row["sms_diff"] = f'{row["messages"] - previous["messages"]:+,}'
            row["sms_pct"] = pct(row["messages"], previous["messages"])
            row["billing_diff"] = f'{row["totalprice"] - previous["totalprice"]:+.5f}'
            row["billing_pct"] = pct(row["totalprice"], previous["totalprice"])
        previous = row


def write_csv(filename, rows, columns):
    with open(filename, "w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        for row in rows:
            output = {
                key: str(value) if isinstance(value, Decimal) else value
                for key, value in row.items()
            }
            writer.writerow({column: output.get(column, "") for column in columns})


def main():
    master_sid = os.environ.get("TWILIO_ACCOUNT_SID", "").strip()
    auth_token = os.environ.get("TWILIO_AUTH_TOKEN", "").strip()
    if not master_sid or not auth_token:
        print("Set TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN.", file=sys.stderr)
        return 2

    today_utc = datetime.now(timezone.utc).date()
    yesterday_utc = today_utc - timedelta(days=1)
    print("Enter an inclusive UTC/GMT date range.")
    from_date = read_date("From Date YYYY-MM-DD", default=yesterday_utc)
    to_date = read_date("To Date YYYY-MM-DD", default=yesterday_utc)

    if from_date > to_date:
        print("From Date cannot be after To Date.", file=sys.stderr)
        return 2
    if to_date > today_utc:
        print(f"To Date cannot be later than {today_utc} UTC.", file=sys.stderr)
        return 2
    if (to_date - from_date).days + 1 > 31:
        print("This detailed message report is limited to 31 inclusive days per run.", file=sys.stderr)
        return 2

    include_subaccounts = os.environ.get("TWILIO_INCLUDE_SUBACCOUNTS", "true").lower() == "true"
    export_details = os.environ.get("TWILIO_EXPORT_MESSAGE_DETAILS", "true").lower() == "true"
    master_client = Client(master_sid, auth_token)

    all_daily = []
    all_senders = []
    all_usage = []
    all_details = []

    try:
        for report_date in date_range(from_date, to_date):
            sender_rows, details = collect_messages(
                master_sid, auth_token, report_date, include_subaccounts
            )
            usage_rows = collect_usage(master_client, report_date, include_subaccounts)
            all_daily.append(daily_summary(report_date, sender_rows, usage_rows))
            all_senders.extend(sender_rows)
            all_usage.extend(usage_rows)
            all_details.extend(details)
    except TwilioRestException as exc:
        print(f"Twilio API error {exc.status}: {exc.msg}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Unable to build report: {exc}", file=sys.stderr)
        return 1

    add_daily_changes(all_daily)

    print("\nDAILY SMS AND TOTAL BILLING SUMMARY\n")
    table(
        ["UTC Date", "Senders", "Messages", "Segments", "Message Cost", "Unpriced",
         "Totalprice", "SMS Diff", "SMS %", "Bill Diff", "Bill %"],
        [[
            row["date_utc"], row["active_senders"], f'{row["messages"]:,}',
            f'{row["segments"]:,}', f'{row["message_cost"]:.5f}', row["unpriced"],
            f'{row["totalprice"]:.5f} {row["currency"]}', row["sms_diff"],
            row["sms_pct"], row["billing_diff"], row["billing_pct"]
        ] for row in all_daily],
    )

    print("\nDATE-WISE SENDING PHONE NUMBER SUMMARY\n")
    table(
        ["UTC Date", "Account", "From Number", "Messages", "Segments", "Cost",
         "Unpriced", "Delivered", "Undelivered", "Failed"],
        [[
            row["date_utc"], row["account_name"], row["from_number"],
            f'{row["messages"]:,}', f'{row["segments"]:,}',
            f'{row["message_cost"]:.5f} {row["currency"]}', row["unpriced"],
            row["delivered"], row["undelivered"], row["failed"]
        ] for row in all_senders],
    )

    print("\nDATE-WISE NON-ZERO BILLING CONTRIBUTORS\n")
    table(
        ["UTC Date", "Category", "Description", "Count", "Usage", "Billing"],
        [[
            row["date_utc"], row["category"], row["description"],
            f'{row["count"]} {row["count_unit"]}'.strip(),
            f'{row["usage"]} {row["usage_unit"]}'.strip(),
            f'{row["billing"]:.5f} {row["currency"]}'
        ] for row in all_usage],
    )

    prefix = f"twilio_{from_date}_to_{to_date}"
    daily_file = f"{prefix}_daily_summary.csv"
    sender_file = f"{prefix}_sender_summary.csv"
    billing_file = f"{prefix}_billing_categories.csv"
    detail_file = f"{prefix}_message_details.csv"

    write_csv(daily_file, all_daily, [
        "date_utc", "active_senders", "messages", "segments", "message_cost",
        "unpriced", "totalprice", "currency", "sms_diff", "sms_pct",
        "billing_diff", "billing_pct"
    ])
    write_csv(sender_file, all_senders, [
        "date_utc", "account_sid", "account_name", "from_number", "messages",
        "segments", "message_cost", "currency", "priced", "unpriced",
        "delivered", "sent", "undelivered", "failed", "other"
    ])
    write_csv(billing_file, all_usage, [
        "date_utc", "category", "description", "count", "count_unit", "usage",
        "usage_unit", "billing", "currency", "as_of_utc"
    ])
    if export_details:
        write_csv(detail_file, all_details, [
            "date_utc", "account_sid", "account_name", "from_number", "to_number",
            "message_sid", "status", "segments", "message_price", "currency",
            "date_sent_utc", "messaging_service_sid", "error_code"
        ])

    print("\nCSV FILES CREATED")
    print(daily_file)
    print(sender_file)
    print(billing_file)
    if export_details:
        print(detail_file)
    print("\nIf Unpriced is greater than zero, rerun later because message pricing is incomplete.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
