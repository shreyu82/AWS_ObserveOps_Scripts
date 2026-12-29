#!/usr/bin/env python3
"""Twilio daily SMS count and billing comparison using a user-entered date."""

import csv
import os
import sys
from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation
from dotenv import load_dotenv
load_dotenv()
try:
    from twilio.rest import Client
    from twilio.base.exceptions import TwilioRestException
except ImportError:
    print("Install dependency: pip install twilio", file=sys.stderr)
    raise SystemExit(2)


def decimal_value(value):
    try:
        return Decimal(str(value or "0"))
    except (InvalidOperation, TypeError, ValueError):
        return Decimal("0")


def read_date():
    while True:
        value = input(
            "Enter comparison date (YYYY-MM-DD). "
            "It will be compared with the previous day: "
        ).strip()
        try:
            return datetime.strptime(value, "%Y-%m-%d").date()
        except ValueError:
            print("Invalid date. Example: 2026-08-11")


def get_daily_sms(client, report_date, label, include_subaccounts=True):
    records = client.usage.records.daily.list(
        category="sms",
        start_date=report_date,
        end_date=report_date,
        include_subaccounts=include_subaccounts,
        limit=20,
    )

    if not records:
        return {
            "period": label,
            "date_utc": report_date.isoformat(),
            "sms_count": 0,
            "sms_usage": 0,
            "billing": Decimal("0"),
            "currency": "N/A",
            "as_of_utc": "No usage record returned",
        }

    return {
        "period": label,
        "date_utc": report_date.isoformat(),
        "sms_count": sum(int(decimal_value(r.count)) for r in records),
        "sms_usage": sum(int(decimal_value(r.usage)) for r in records),
        "billing": sum((decimal_value(r.price) for r in records), Decimal("0")),
        "currency": str(records[0].price_unit or "N/A").upper(),
        "as_of_utc": str(records[0].as_of or "N/A"),
    }


def pct_change(current, previous):
    if previous == 0:
        return "0.00%" if current == 0 else "NEW"
    return f"{((current - previous) / abs(previous) * Decimal('100')):+.2f}%"


def print_table(previous, selected):
    count_diff = selected["sms_count"] - previous["sms_count"]
    bill_diff = selected["billing"] - previous["billing"]
    rows = [
        [previous["period"], previous["date_utc"], f'{previous["sms_count"]:,}',
         f'{previous["billing"]:.5f} {previous["currency"]}', "-", "-"],
        [selected["period"], selected["date_utc"], f'{selected["sms_count"]:,}',
         f'{selected["billing"]:.5f} {selected["currency"]}', "-", "-"],
        ["Difference", f'{previous["date_utc"]} -> {selected["date_utc"]}',
         f'{count_diff:+,}', f'{bill_diff:+.5f} {selected["currency"]}',
         pct_change(Decimal(selected["sms_count"]), Decimal(previous["sms_count"])),
         pct_change(selected["billing"], previous["billing"])],
    ]
    headers = ["Period", "UTC Date", "SMS Count", "Billing", "Count Change", "Billing Change"]
    widths = [max(len(headers[i]), *(len(str(r[i])) for r in rows)) for i in range(len(headers))]
    line = "+-" + "-+-".join("-" * w for w in widths) + "-+"
    print("\nTwilio Daily SMS Billing Comparison\n")
    print(line)
    print("| " + " | ".join(headers[i].ljust(widths[i]) for i in range(len(headers))) + " |")
    print(line)
    for row in rows:
        print("| " + " | ".join(str(row[i]).ljust(widths[i]) for i in range(len(headers))) + " |")
    print(line)
    return count_diff, bill_diff


def save_csv(previous, selected, count_diff, bill_diff):
    filename = f'twilio_sms_billing_{previous["date_utc"]}_vs_{selected["date_utc"]}.csv'
    with open(filename, "w", newline="", encoding="utf-8-sig") as file:
        writer = csv.writer(file)
        writer.writerow(["Period", "UTC Date", "SMS Count", "Billing", "Currency", "As Of UTC"])
        writer.writerow([previous["period"], previous["date_utc"], previous["sms_count"],
                         previous["billing"], previous["currency"], previous["as_of_utc"]])
        writer.writerow([selected["period"], selected["date_utc"], selected["sms_count"],
                         selected["billing"], selected["currency"], selected["as_of_utc"]])
        writer.writerow(["Difference", f'{previous["date_utc"]} -> {selected["date_utc"]}',
                         count_diff, bill_diff, selected["currency"], selected["as_of_utc"]])
    return filename


def main():
    sid = os.environ.get("TWILIO_ACCOUNT_SID", "").strip()
    token = os.environ.get("TWILIO_AUTH_TOKEN", "").strip()
    if not sid or not token:
        print("Set TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN environment variables.", file=sys.stderr)
        return 2

    selected_date = read_date()
    previous_date = selected_date - timedelta(days=1)
    client = Client(sid, token)

    try:
        previous = get_daily_sms(client, previous_date, "Previous Day")
        selected = get_daily_sms(client, selected_date, "Selected Date")
    except TwilioRestException as exc:
        print(f"Twilio API error {exc.status}: {exc.msg}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Unable to retrieve Twilio usage: {exc}", file=sys.stderr)
        return 1

    count_diff, bill_diff = print_table(previous, selected)
    csv_file = save_csv(previous, selected, count_diff, bill_diff)
    print(f"\nCSV saved: {csv_file}")
    print("Note: Twilio Usage Record dates are UTC/GMT. A current-day value can still change.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
