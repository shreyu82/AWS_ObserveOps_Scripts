#!/usr/bin/env python3
"""Compare yesterday's and today's Twilio SMS usage and billing.

Twilio Usage Record dates are GMT/UTC dates. Credentials are read only from
environment variables. The report is printed as a table and saved as CSV.
"""

import argparse
import csv
import os
import sys
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path

from dotenv import load_dotenv
load_dotenv()

print("Current Folder:", os.getcwd())
print("SID:", os.getenv("TWILIO_ACCOUNT_SID"))
load_dotenv(Path(__file__).parent / ".env")

try:
    from twilio.rest import Client
    from twilio.base.exceptions import TwilioRestException
except ImportError:
    print("Missing package: twilio. Install it with: pip install twilio", file=sys.stderr)
    raise SystemExit(2)


def to_decimal(value):
    try:
        return Decimal(str(value or "0"))
    except (InvalidOperation, ValueError, TypeError):
        return Decimal("0")


def record_to_row(record, label):
    return {
        "period": label,
        "date_utc": str(record.start_date),
        "sms_count": int(to_decimal(record.count)),
        "sms_usage": int(to_decimal(record.usage)),
        "usage_unit": str(record.usage_unit or "messages"),
        "billing": to_decimal(record.price),
        "currency": str(record.price_unit or "").upper(),
        "as_of_utc": str(record.as_of or "N/A"),
    }


def empty_row(date_value, label):
    return {
        "period": label,
        "date_utc": date_value.isoformat(),
        "sms_count": 0,
        "sms_usage": 0,
        "usage_unit": "messages",
        "billing": Decimal("0"),
        "currency": "N/A",
        "as_of_utc": "No usage record returned",
    }


def fetch_sms_day(client, date_value, label, include_subaccounts=True):
    records = client.usage.records.daily.list(
        category="sms",
        start_date=date_value,
        end_date=date_value,
        include_subaccounts=include_subaccounts,
        limit=20,
    )
    if not records:
        return empty_row(date_value, label)
    # With category=sms and one date, Twilio normally returns one aggregate record.
    # Sum defensively in case more than one record is returned.
    rows = [record_to_row(record, label) for record in records]
    first = rows[0]
    first["sms_count"] = sum(row["sms_count"] for row in rows)
    first["sms_usage"] = sum(row["sms_usage"] for row in rows)
    first["billing"] = sum((row["billing"] for row in rows), Decimal("0"))
    return first


def percent_change(current, previous):
    if previous == 0:
        return "N/A" if current == 0 else "NEW"
    return f"{((current - previous) / abs(previous) * Decimal('100')):+.2f}%"


def money(value, currency):
    return f"{value:.5f} {currency}".strip()


def make_comparison(yesterday, today):
    same_currency = yesterday["currency"] == today["currency"]
    currency = today["currency"] if same_currency else "MIXED"
    return {
        "period": "Change: Today vs Yesterday",
        "date_utc": f'{yesterday["date_utc"]} -> {today["date_utc"]}',
        "sms_count": today["sms_count"] - yesterday["sms_count"],
        "sms_usage": today["sms_usage"] - yesterday["sms_usage"],
        "usage_unit": today["usage_unit"],
        "billing": today["billing"] - yesterday["billing"],
        "currency": currency,
        "count_change_pct": percent_change(Decimal(today["sms_count"]), Decimal(yesterday["sms_count"])),
        "billing_change_pct": percent_change(today["billing"], yesterday["billing"]),
        "as_of_utc": today["as_of_utc"],
    }


def print_table(yesterday, today, comparison):
    headers = [
        "Period", "UTC Date", "SMS Count", "SMS Usage", "Billing",
        "Count Change", "Billing Change", "As Of (UTC)"
    ]
    data = [
        [yesterday["period"], yesterday["date_utc"], f'{yesterday["sms_count"]:,}',
         f'{yesterday["sms_usage"]:,} {yesterday["usage_unit"]}',
         money(yesterday["billing"], yesterday["currency"]), "-", "-", yesterday["as_of_utc"]],
        [today["period"], today["date_utc"], f'{today["sms_count"]:,}',
         f'{today["sms_usage"]:,} {today["usage_unit"]}',
         money(today["billing"], today["currency"]), "-", "-", today["as_of_utc"]],
        [comparison["period"], comparison["date_utc"], f'{comparison["sms_count"]:+,}',
         f'{comparison["sms_usage"]:+,} {comparison["usage_unit"]}',
         money(comparison["billing"], comparison["currency"]),
         comparison["count_change_pct"], comparison["billing_change_pct"], comparison["as_of_utc"]],
    ]
    widths = [max(len(str(h)), *(len(str(row[i])) for row in data)) for i, h in enumerate(headers)]
    border = "+-" + "-+-".join("-" * width for width in widths) + "-+"
    print(border)
    print("| " + " | ".join(headers[i].ljust(widths[i]) for i in range(len(headers))) + " |")
    print(border)
    for row in data:
        print("| " + " | ".join(str(row[i]).ljust(widths[i]) for i in range(len(headers))) + " |")
    print(border)


def write_csv(path, yesterday, today, comparison):
    columns = [
        "period", "date_utc", "sms_count", "sms_usage", "usage_unit", "billing",
        "currency", "count_change_pct", "billing_change_pct", "as_of_utc"
    ]
    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        for source in (yesterday, today, comparison):
            writer.writerow({column: source.get(column, "") for column in columns})


def main():
    parser = argparse.ArgumentParser(description="Compare Twilio SMS billing for today and yesterday.")
    parser.add_argument("--today", help="UTC/GMT date in YYYY-MM-DD. Default: current UTC date")
    parser.add_argument("--account-only", action="store_true",
                        help="Exclude subaccount usage; default includes master account and subaccounts")
    parser.add_argument("--csv", help="Output CSV path")
    args = parser.parse_args()

    account_sid = os.environ.get("TWILIO_ACCOUNT_SID", "").strip()
    auth_token = os.environ.get("TWILIO_AUTH_TOKEN", "").strip()
    if not account_sid or not auth_token:
        print("Set TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN environment variables.", file=sys.stderr)
        return 2

    try:
        today_utc = (
            datetime.strptime(args.today, "%Y-%m-%d").date()
            if args.today else datetime.now(timezone.utc).date()
        )
    except ValueError:
        print("--today must use YYYY-MM-DD format.", file=sys.stderr)
        return 2

    yesterday_utc = today_utc - timedelta(days=1)
    csv_path = Path(args.csv or f"twilio_sms_billing_{yesterday_utc}_vs_{today_utc}.csv")
    client = Client(account_sid, auth_token)

    try:
        yesterday = fetch_sms_day(client, yesterday_utc, "Yesterday", not args.account_only)
        today = fetch_sms_day(client, today_utc, "Today", not args.account_only)
    except TwilioRestException as exc:
        print(f"Twilio API error {exc.status}: {exc.msg}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Failed to retrieve Twilio usage: {exc}", file=sys.stderr)
        return 1

    comparison = make_comparison(yesterday, today)
    print(f"\nTwilio Daily SMS Billing Comparison (Twilio usage dates are UTC/GMT)\n")
    print_table(yesterday, today, comparison)
    write_csv(csv_path, yesterday, today, comparison)
    print(f"\nCSV saved: {csv_path.resolve()}")
    print("Note: Today's figures are in-progress and may change as Twilio updates usage records.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
