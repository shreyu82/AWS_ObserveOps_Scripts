#!/usr/bin/env python3
"""Twilio daily SMS usage and billing report for an inclusive From/To date range."""

import csv
import os
import sys
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from dotenv import load_dotenv

load_dotenv()
try:
    from twilio.rest import Client
    from twilio.base.exceptions import TwilioRestException
except ImportError:
    print("Install dependency: pip install twilio", file=sys.stderr)
    raise SystemExit(2)


def as_decimal(value):
    try:
        return Decimal(str(value or "0"))
    except (InvalidOperation, TypeError, ValueError):
        return Decimal("0")


def read_date(prompt, default=None):
    while True:
        suffix = f" [{default.isoformat()}]" if default else ""
        value = input(f"{prompt}{suffix}: ").strip()
        if not value and default:
            return default
        try:
            return datetime.strptime(value, "%Y-%m-%d").date()
        except ValueError:
            print("Invalid date. Use YYYY-MM-DD, for example 2026-08-11.")


def fetch_daily_sms(client, report_date, include_subaccounts=True):
    records = client.usage.records.daily.list(
        category="sms",
        start_date=report_date,
        end_date=report_date,
        include_subaccounts=include_subaccounts,
        limit=20,
    )

    if not records:
        return {
            "date_utc": report_date.isoformat(),
            "sms_count": 0,
            "sms_usage": 0,
            "billing": Decimal("0"),
            "currency": "N/A",
            "as_of_utc": "No usage record returned",
        }

    return {
        "date_utc": report_date.isoformat(),
        "sms_count": sum(int(as_decimal(r.count)) for r in records),
        "sms_usage": sum(int(as_decimal(r.usage)) for r in records),
        "billing": sum((as_decimal(r.price) for r in records), Decimal("0")),
        "currency": str(records[0].price_unit or "N/A").upper(),
        "as_of_utc": str(records[0].as_of or "N/A"),
    }


def percent_change(current, previous):
    if previous == 0:
        return "0.00%" if current == 0 else "NEW"
    return f"{((current - previous) / abs(previous) * Decimal('100')):+.2f}%"


def add_comparisons(rows):
    previous = None
    for row in rows:
        if previous is None:
            row["sms_change"] = "-"
            row["sms_change_pct"] = "-"
            row["billing_change"] = "-"
            row["billing_change_pct"] = "-"
        else:
            count_change = row["sms_count"] - previous["sms_count"]
            bill_change = row["billing"] - previous["billing"]
            row["sms_change"] = f"{count_change:+,}"
            row["sms_change_pct"] = percent_change(
                Decimal(row["sms_count"]), Decimal(previous["sms_count"])
            )
            row["billing_change"] = f"{bill_change:+.5f}"
            row["billing_change_pct"] = percent_change(
                row["billing"], previous["billing"]
            )
        previous = row


def print_table(rows):
    headers = [
        "UTC Date", "SMS Count", "Billing", "SMS Diff", "SMS %",
        "Billing Diff", "Billing %", "As Of UTC"
    ]
    display = []
    for row in rows:
        display.append([
            row["date_utc"],
            f'{row["sms_count"]:,}',
            f'{row["billing"]:.5f} {row["currency"]}',
            row["sms_change"],
            row["sms_change_pct"],
            row["billing_change"],
            row["billing_change_pct"],
            row["as_of_utc"],
        ])

    widths = [max(len(headers[i]), *(len(str(r[i])) for r in display)) for i in range(len(headers))]
    border = "+-" + "-+-".join("-" * width for width in widths) + "-+"
    print("\nTwilio Daily SMS Usage and Billing Report\n")
    print(border)
    print("| " + " | ".join(headers[i].ljust(widths[i]) for i in range(len(headers))) + " |")
    print(border)
    for row in display:
        print("| " + " | ".join(str(row[i]).ljust(widths[i]) for i in range(len(headers))) + " |")
    print(border)


def save_csv(rows, from_date, to_date):
    filename = f"twilio_sms_billing_{from_date}_to_{to_date}.csv"
    columns = [
        "date_utc", "sms_count", "sms_usage", "billing", "currency",
        "sms_change", "sms_change_pct", "billing_change",
        "billing_change_pct", "as_of_utc"
    ]
    with open(filename, "w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        for row in rows:
            output = dict(row)
            output["billing"] = str(output["billing"])
            writer.writerow({column: output.get(column, "") for column in columns})
    return filename


def main():
    sid = os.environ.get("TWILIO_ACCOUNT_SID", "").strip()
    token = os.environ.get("TWILIO_AUTH_TOKEN", "").strip()
    if not sid or not token:
        print("Set TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN environment variables.", file=sys.stderr)
        return 2

    today_utc = datetime.now(timezone.utc).date()
    print("Enter the inclusive Twilio Usage Record date range (UTC/GMT).")
    from_date = read_date("From Date YYYY-MM-DD")
    to_date = read_date("To Date YYYY-MM-DD; press Enter for today", default=today_utc)

    if from_date > to_date:
        print("From Date cannot be after To Date.", file=sys.stderr)
        return 2
    if to_date > today_utc:
        print(f"To Date cannot be later than today's UTC date: {today_utc}", file=sys.stderr)
        return 2

    total_days = (to_date - from_date).days + 1
    if total_days > 366:
        print("Date range cannot exceed 366 inclusive days.", file=sys.stderr)
        return 2

    client = Client(sid, token)
    rows = []
    current = from_date
    try:
        while current <= to_date:
            rows.append(fetch_daily_sms(client, current, include_subaccounts=True))
            current += timedelta(days=1)
    except TwilioRestException as exc:
        print(f"Twilio API error {exc.status}: {exc.msg}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Unable to retrieve Twilio usage: {exc}", file=sys.stderr)
        return 1

    add_comparisons(rows)
    print_table(rows)

    total_sms = sum(row["sms_count"] for row in rows)
    total_billing = sum((row["billing"] for row in rows), Decimal("0"))
    currencies = sorted({row["currency"] for row in rows if row["currency"] != "N/A"})
    currency = currencies[0] if len(currencies) == 1 else "MIXED/N/A"
    print(f"\nRange Total SMS : {total_sms:,}")
    print(f"Range Billing   : {total_billing:.5f} {currency}")

    csv_file = save_csv(rows, from_date, to_date)
    print(f"CSV saved       : {csv_file}")
    if to_date == today_utc:
        print("Note            : Today's billing is in progress and can change.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
