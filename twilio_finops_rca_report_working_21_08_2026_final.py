#!/usr/bin/env python3
"""
Twilio FinOps RCA Report - multi-date SMS sender, billing, HTML and Excel report.

What this script does:
1. Reads TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN from environment or .env.
2. Uses Windows/system certificates through pip-system-certs when available.
3. Supports TWILIO_CA_BUNDLE, HTTPS_PROXY, HTTP_PROXY and NO_PROXY.
4. Fetches Twilio message details in batch/page size of 1000.
5. Fetches daily Usage API records and uses Twilio totalprice as final daily bill.
6. Generates xlsx and html reports with:
   - Report Summary
   - Daily SMS Billing Summary
   - Budget Overview
   - Cost Breakdown
   - Breach Analysis
   - Good Bad Day Daily
   - Good Bad KPI Comparison
   - Bad Day RCA Reasons
   - Root cause contributing factors
   - Recommended next steps
   - Sender / From number analysis
   - Alert type analysis from SMS body
   - Error code analysis
   - Message-level details
   - One single .xlsx file by default

Important billing rule:
Twilio Usage API categories can overlap. Final daily billing is taken from the
Twilio 'totalprice' category and is not calculated by adding all categories.

Install:
  python -m pip install --upgrade twilio requests python-dotenv pip-system-certs pandas xlsxwriter plotly python-dateutil

Run examples:
  python twilio_finops_rca_report.py --from-date 2026-08-05 --to-date 2026-08-19 --budget 160 --warning-level 160 --threshold 175
  python twilio_finops_rca_report.py --days 15 --budget 160
"""

import argparse
import csv
import html
import json
import os
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

try:
    import pandas as pd
    import plotly.express as px
    import plotly.graph_objects as go
except ImportError as exc:
    print("Missing report packages. Install: python -m pip install pandas xlsxwriter plotly python-dateutil", file=sys.stderr)
    raise SystemExit(2) from exc


def configure_system_certificates():
    """Enable Windows/system certificate-store support if pip-system-certs is installed."""
    try:
        from pip_system_certs.wrapt_requests import inject_truststore
        inject_truststore()
        print("SSL: Windows/system certificate store enabled.")
        return True
    except ImportError:
        print("SSL notice: pip-system-certs is not installed. Install: python -m pip install --upgrade pip-system-certs", file=sys.stderr)
        return False
    except Exception as exc:
        print(f"SSL notice: Unable to initialize Windows/system certificates: {exc}", file=sys.stderr)
        return False


SYSTEM_CERTIFICATES_ENABLED = configure_system_certificates()

try:
    import requests
    from twilio.base.exceptions import TwilioRestException
    from twilio.http.http_client import TwilioHttpClient
    from twilio.rest import Client
except ImportError as exc:
    print("Missing Twilio packages. Install: python -m pip install twilio requests python-dotenv pip-system-certs", file=sys.stderr)
    raise SystemExit(2) from exc


ERROR_CODE_MAP = {
    "21211": "Invalid phone number",
    "21268": "To number not reachable or invalid for destination",
    "21408": "Permission to send SMS to destination not enabled",
    "21610": "Message blocked because recipient unsubscribed",
    "21612": "Cannot route to destination",
    "21614": "To number is not a valid mobile number",
    "21635": "Messaging service or channel configuration issue",
    "30003": "Unreachable destination handset",
    "30004": "Message blocked",
    "30005": "Unknown destination handset",
    "30006": "Landline or unreachable carrier",
    "30007": "Carrier violation or message filtered",
    "30008": "Unknown delivery error",
    "30450": "Twilio delivery error or carrier delivery failure",
    "60005": "Destination delivery failure",
}

ALERT_PATTERNS = [
    ("OTP / Security Verification", [r"security code", r"verification code", r"verify your phone", r"\botp\b"]),
    ("Smart Thermostat", [r"A954", r"Smart Thermostat", r"thermostat"]),
    ("Electric Water Heater", [r"Electric Water Heater", r"\bA102\b", r"water heater"]),
    ("Heat Pump Water Heater", [r"Heat Pump Water Heater", r"heat\s*pump", r"heatpu"]),
    ("TotalView Notification", [r"TotalView Notification", r"TotalView", r"New Alert", r"New Alarm"]),
    ("Heating System Alert", [r"issue has been detected.*heating", r"heating"]),
    ("EcoNet Alert", [r"EcoNet Alert", r"EcoNet"]),
]

COMPILED_ALERT_PATTERNS = [(name, [re.compile(x, re.I) for x in patterns]) for name, patterns in ALERT_PATTERNS]


def dec(value):
    try:
        return Decimal(str(value or "0"))
    except (InvalidOperation, ValueError, TypeError):
        return Decimal("0")


def spend(value):
    return abs(dec(value))


def money(value, places=4):
    try:
        return f"${float(value):,.{places}f}"
    except Exception:
        return str(value)


def read_bool_env(name, default=True):
    value = os.environ.get(name, "true" if default else "false").strip().lower()
    return value in {"true", "1", "yes", "y", "on"}


def date_range(start_date, end_date):
    cur = start_date
    while cur <= end_date:
        yield cur
        cur += timedelta(days=1)


def classify_alert_type(body):
    text = body or ""
    for name, regexes in COMPILED_ALERT_PATTERNS:
        if any(r.search(text) for r in regexes):
            return name
    return "Other / Unknown"


def extract_template(body):
    text = (body or "").strip()
    if not text:
        return "Blank Body"
    text = re.sub(r"\b\d{4,}\b", "<NUM>", text)
    text = re.sub(r"\b[A-Fa-f0-9]{8,}\b", "<ID>", text)
    text = re.sub(r"\s+", " ", text)
    return text[:160]


def usage_component(category, description):
    text = f"{category or ''} {description or ''}".lower()
    if "totalprice" in text:
        return "Total Price"
    if "carrier" in text:
        return "SMS Carrier Fees"
    if "experiment-india-sms" in text or "india" in text:
        return "experiment-india-sms charges"
    if "a2p" in text or "registration" in text:
        return "A2P Registration Fees"
    if "phone number" in text or "phonenumber" in text or "numbers" in text:
        return "Phone Number Fees"
    if "support" in text:
        return "Premium Support"
    if "pumping" in text:
        return "SMS Pumping Protection"
    if "sms" in text or "message" in text:
        return "Base SMS Charges"
    return "Other Twilio Charges"


def build_twilio_http_client():
    timeout = int(os.environ.get("TWILIO_HTTP_TIMEOUT", "60"))
    max_retries = int(os.environ.get("TWILIO_HTTP_MAX_RETRIES", "3"))
    http_client = TwilioHttpClient(timeout=timeout, max_retries=max_retries)
    if http_client.session is None:
        raise RuntimeError("Twilio HTTP client did not create a Requests session.")
    http_client.session.trust_env = True
    ca_bundle = os.environ.get("TWILIO_CA_BUNDLE", "").strip()
    if ca_bundle:
        ca_bundle = os.path.abspath(os.path.expandvars(os.path.expanduser(ca_bundle)))
        if not os.path.isfile(ca_bundle):
            raise FileNotFoundError(f"TWILIO_CA_BUNDLE certificate file was not found: {ca_bundle}")
        http_client.session.verify = ca_bundle
        os.environ["REQUESTS_CA_BUNDLE"] = ca_bundle
        print(f"SSL: Using corporate CA bundle: {ca_bundle}")
    else:
        http_client.session.verify = True
        print("SSL: Using certificates trusted by Windows." if SYSTEM_CERTIFICATES_ENABLED else "SSL: Using Python default trusted certificates.")
    if os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy"):
        print("Proxy: HTTPS proxy configuration detected.")
    return http_client


def create_twilio_client(username, password, account_sid=None):
    http_client = build_twilio_http_client()
    if account_sid:
        return Client(username=username, password=password, account_sid=account_sid, http_client=http_client)
    return Client(username=username, password=password, http_client=http_client)


def account_clients(master_sid, auth_token, include_subaccounts):
    master_client = create_twilio_client(master_sid, auth_token)
    yield master_sid, "Master", master_client
    if not include_subaccounts:
        return
    print("Discovering active Twilio subaccounts...")
    for account in master_client.api.v2010.accounts.stream(status="active", limit=1000):
        if account.sid == master_sid:
            continue
        name = account.friendly_name or "Subaccount"
        yield account.sid, name, create_twilio_client(master_sid, auth_token, account_sid=account.sid)


def outbound_messages_for_day(client, report_date, batch_size=1000):
    """Retrieve outbound SMS records for one UTC date in batch size of 1000."""
    start_utc = datetime.combine(report_date, datetime.min.time(), tzinfo=timezone.utc)
    end_utc = start_utc + timedelta(days=1)
    fetched = retained = 0
    batch_count = 0

    # Twilio helper library streams API pages internally. page_size controls batch size.
    messages = client.messages.stream(
        date_sent_after=start_utc,
        date_sent_before=end_utc,
        limit=None,
        page_size=batch_size,
    )

    for message in messages:
        fetched += 1
        if fetched % batch_size == 0:
            batch_count += 1
            print(f"    batch {batch_count}: fetched {fetched:,} messages so far")

        sent_time = message.date_sent or message.date_created
        if sent_time is None:
            continue
        if sent_time.tzinfo is None:
            sent_time = sent_time.replace(tzinfo=timezone.utc)
        sent_utc = sent_time.astimezone(timezone.utc)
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

    print(f"    fetched={fetched:,}, outbound SMS retained={retained:,}")


def collect_messages(master_sid, auth_token, report_date, include_subaccounts, batch_size=1000):
    grouped = defaultdict(lambda: {
        "messages": 0, "segments": 0, "message_cost": Decimal("0"), "priced": 0,
        "unpriced": 0, "delivered": 0, "sent": 0, "undelivered": 0, "failed": 0,
        "received": 0, "other": 0, "currency": "USD",
    })
    details = []
    for account_sid, account_name, client in account_clients(master_sid, auth_token, include_subaccounts):
        print(f"  {report_date} | {account_name} | {account_sid}")
        for message in outbound_messages_for_day(client, report_date, batch_size=batch_size):
            sender = str(getattr(message, "from_", None) or "Unknown").strip()
            recipient = str(getattr(message, "to", None) or "").strip()
            key = (report_date.isoformat(), account_sid, account_name, sender)
            row = grouped[key]
            segments = int(dec(getattr(message, "num_segments", 0)))
            status = str(message.status or "other").strip().lower()
            price = spend(getattr(message, "price", None))
            row["messages"] += 1
            row["segments"] += segments
            if getattr(message, "price", None) is None:
                row["unpriced"] += 1
            else:
                row["priced"] += 1
                row["message_cost"] += price
            row[status if status in {"delivered", "sent", "undelivered", "failed", "received"} else "other"] += 1
            row["currency"] = "USD"
            date_sent = message.date_sent or message.date_created
            if date_sent and date_sent.tzinfo is None:
                date_sent = date_sent.replace(tzinfo=timezone.utc)
            date_sent_utc = date_sent.astimezone(timezone.utc).isoformat() if date_sent else ""
            body = str(getattr(message, "body", None) or "")
            error_code = str(getattr(message, "error_code", None) or "")
            details.append({
                "date_utc": report_date.isoformat(),
                "date_sent_utc": date_sent_utc,
                "account_sid": account_sid,
                "account_name": account_name,
                "from_number": sender,
                "to_number": recipient,
                "message_sid": str(message.sid or ""),
                "status": status,
                "direction": str(message.direction or ""),
                "segments": segments,
                "message_price_usd": price,
                "currency": "USD",
                "messaging_service_sid": str(getattr(message, "messaging_service_sid", None) or ""),
                "error_code": error_code,
                "error_name": ERROR_CODE_MAP.get(error_code, str(getattr(message, "error_message", None) or "")),
                "error_message": str(getattr(message, "error_message", None) or ERROR_CODE_MAP.get(error_code, "")),
                "body": body,
                "alert_type": classify_alert_type(body),
                "template": extract_template(body),
                "is_failed_or_undelivered": status in {"failed", "undelivered"},
            })
    sender_rows = []
    for key, values in grouped.items():
        date_utc, account_sid, account_name, sender = key
        sender_rows.append({"date_utc": date_utc, "account_sid": account_sid, "account_name": account_name, "from_number": sender, **values})
    sender_rows.sort(key=lambda row: (row["date_utc"], -row["message_cost"], -row["segments"]))
    return sender_rows, details


def collect_usage(client, report_date, include_subaccounts):
    rows = []
    records = client.usage.records.list(start_date=report_date, end_date=report_date, include_subaccounts=include_subaccounts, limit=1000)
    for record in records:
        billing = spend(record.price)
        usage = dec(record.usage)
        count = dec(record.count)
        if billing == 0 and usage == 0 and count == 0:
            continue
        category = str(record.category or "")
        description = str(record.description or "")
        rows.append({
            "date_utc": report_date.isoformat(),
            "category": category,
            "description": description,
            "component": usage_component(category, description),
            "count": str(record.count or "0"),
            "count_unit": str(record.count_unit or ""),
            "usage": str(record.usage or "0"),
            "usage_unit": str(record.usage_unit or ""),
            "billing_usd": billing,
            "currency": "USD",
            "as_of_utc": str(record.as_of or ""),
        })
    rows.sort(key=lambda row: row["billing_usd"], reverse=True)
    return rows


def collect_monthly_usage(client, from_date, to_date, include_subaccounts):
    rows = []
    records = client.usage.records.monthly.list(start_date=from_date, end_date=to_date, include_subaccounts=include_subaccounts, limit=1000)
    for record in records:
        billing = spend(record.price)
        usage = dec(record.usage)
        count = dec(record.count)
        if billing == 0 and usage == 0 and count == 0:
            continue
        category = str(record.category or "")
        description = str(record.description or "")
        searchable = f"{category} {description}".lower()
        rows.append({
            "month_start_utc": str(record.start_date or ""),
            "month_end_utc": str(record.end_date or ""),
            "billing_type": "Premium/Support" if "support" in searchable else "Other monthly usage",
            "category": category,
            "description": description,
            "component": usage_component(category, description),
            "count": str(record.count or "0"),
            "count_unit": str(record.count_unit or ""),
            "usage": str(record.usage or "0"),
            "usage_unit": str(record.usage_unit or ""),
            "billing_usd": billing,
            "currency": "USD",
            "as_of_utc": str(record.as_of or ""),
        })
    return rows


def get_totalprice_record(usage_rows):
    return next((row for row in usage_rows if str(row.get("category", "")).strip().lower() == "totalprice"), None)


def pct(current, previous):
    current = dec(current)
    previous = dec(previous)
    if previous == 0:
        return "0.00%" if current == 0 else "NEW"
    return f"{((current - previous) / abs(previous) * Decimal('100')):+.2f}%"


def daily_summary(report_date, sender_rows, usage_rows):
    totalprice_record = get_totalprice_record(usage_rows)
    totalprice = totalprice_record["billing_usd"] if totalprice_record else Decimal("0")
    return {
        "date_utc": report_date.isoformat(),
        "active_senders": len({(row["account_sid"], row["from_number"]) for row in sender_rows}),
        "messages": sum(row["messages"] for row in sender_rows),
        "segments": sum(row["segments"] for row in sender_rows),
        "message_cost_usd": sum((row["message_cost"] for row in sender_rows), Decimal("0")),
        "unpriced": sum(row["unpriced"] for row in sender_rows),
        "totalprice_usd": totalprice,
        "currency": "USD",
        "sms_diff": "-",
        "sms_pct": "-",
        "billing_diff_usd": "-",
        "billing_pct": "-",
    }


def add_daily_changes(rows):
    previous = None
    for row in rows:
        if previous:
            sms_difference = row["messages"] - previous["messages"]
            billing_difference = row["totalprice_usd"] - previous["totalprice_usd"]
            row["sms_diff"] = f"{sms_difference:+,}"
            row["sms_pct"] = pct(row["messages"], previous["messages"])
            row["billing_diff_usd"] = f"{billing_difference:+.5f}"
            row["billing_pct"] = pct(row["totalprice_usd"], previous["totalprice_usd"])
        previous = row


def df_from_records(records):
    df = pd.DataFrame(records)
    for col in df.columns:
        if df[col].apply(lambda x: isinstance(x, Decimal)).any():
            df[col] = df[col].apply(lambda x: float(x) if isinstance(x, Decimal) else x)
    return df


def classify_good_bad(daily_df, budget):
    df = daily_df.copy()
    df["day_type"] = df["totalprice_usd"].apply(lambda x: "Bad Day" if float(x) >= budget else "Good Day")
    if df["day_type"].nunique() == 1 and len(df) >= 4:
        low = df["totalprice_usd"].quantile(0.25)
        high = df["totalprice_usd"].quantile(0.75)
        df["day_type"] = df["totalprice_usd"].apply(lambda x: "Good/Baseline Day" if x <= low else ("Bad/Spike Day" if x >= high else "Normal Day"))
    df["over_budget_by_usd"] = df["totalprice_usd"] - budget
    df["segments_per_message"] = df.apply(lambda r: r["segments"] / r["messages"] if r["messages"] else 0, axis=1)
    df["message_cost_share_pct"] = df.apply(lambda r: r["message_cost_usd"] / r["totalprice_usd"] * 100 if r["totalprice_usd"] else 0, axis=1)
    return df



def build_cost_breakdown_x_factor(usage_df, daily_df, budget):
    """Compare every Cost Breakdown field date-wise and identify the X factor.

    The X factor is the cost-breakdown row that contributes the largest positive swing
    for a date. It compares each component/category/description against:
    1. Previous day value for the same field
    2. Baseline average for the same field excluding the current date
    3. Daily budget gap
    """
    columns = [
        "date_utc", "x_factor_rank", "component", "category", "description",
        "current_usd", "previous_day_usd", "delta_vs_previous_usd",
        "baseline_avg_usd", "delta_vs_baseline_usd", "daily_totalprice_usd",
        "budget_usd", "over_budget_by_usd", "impact_share_of_overage_pct", "x_factor_reason"
    ]
    if usage_df is None or usage_df.empty or daily_df is None or daily_df.empty:
        return pd.DataFrame(columns=columns)

    contributor = usage_df[usage_df["component"] != "Total Price"].copy()
    if contributor.empty:
        return pd.DataFrame(columns=columns)

    grouped = contributor.groupby(["date_utc", "component", "category", "description"], as_index=False)["billing_usd"].sum()
    all_dates = sorted(daily_df["date_utc"].astype(str).unique())
    all_fields = grouped[["component", "category", "description"]].drop_duplicates()

    # Build complete date x field matrix so missing field on a day is treated as zero.
    matrix_rows = []
    for d in all_dates:
        for _, f in all_fields.iterrows():
            match = grouped[
                (grouped["date_utc"] == d) &
                (grouped["component"] == f["component"]) &
                (grouped["category"] == f["category"]) &
                (grouped["description"] == f["description"])
            ]
            value = float(match["billing_usd"].sum()) if not match.empty else 0.0
            matrix_rows.append({
                "date_utc": d,
                "component": f["component"],
                "category": f["category"],
                "description": f["description"],
                "current_usd": value,
            })
    matrix = pd.DataFrame(matrix_rows)

    total_map = daily_df.set_index("date_utc")["totalprice_usd"].astype(float).to_dict()
    rows = []
    for d in all_dates:
        current_day = matrix[matrix["date_utc"] == d].copy()
        prev_date = all_dates[all_dates.index(d) - 1] if all_dates.index(d) > 0 else None
        for idx, r in current_day.iterrows():
            field_mask = (
                (matrix["component"] == r["component"]) &
                (matrix["category"] == r["category"]) &
                (matrix["description"] == r["description"])
            )
            prev_value = 0.0
            if prev_date:
                prev_match = matrix[field_mask & (matrix["date_utc"] == prev_date)]
                prev_value = float(prev_match["current_usd"].sum()) if not prev_match.empty else 0.0
            baseline_series = matrix[field_mask & (matrix["date_utc"] != d)]["current_usd"]
            baseline_avg = float(baseline_series.mean()) if not baseline_series.empty else 0.0
            current = float(r["current_usd"])
            delta_prev = current - prev_value
            delta_base = current - baseline_avg
            total = float(total_map.get(d, 0.0))
            over_budget = total - float(budget)
            impact_share = (delta_base / over_budget * 100.0) if over_budget > 0 and delta_base > 0 else 0.0
            reason_bits = []
            if delta_base > 0:
                reason_bits.append(f"{r['component']} is {money(delta_base)} above baseline")
            if delta_prev > 0:
                reason_bits.append(f"{money(delta_prev)} higher than previous day")
            if current > 0:
                reason_bits.append(f"current value {money(current)}")
            reason = "; ".join(reason_bits) if reason_bits else "No positive spike for this field"
            rows.append({
                "date_utc": d,
                "component": r["component"],
                "category": r["category"],
                "description": r["description"],
                "current_usd": current,
                "previous_day_usd": prev_value,
                "delta_vs_previous_usd": delta_prev,
                "baseline_avg_usd": baseline_avg,
                "delta_vs_baseline_usd": delta_base,
                "daily_totalprice_usd": total,
                "budget_usd": float(budget),
                "over_budget_by_usd": over_budget,
                "impact_share_of_overage_pct": impact_share,
                "x_factor_reason": reason,
            })
    out = pd.DataFrame(rows)
    if out.empty:
        return pd.DataFrame(columns=columns)
    out["positive_spike_score"] = out[["delta_vs_baseline_usd", "delta_vs_previous_usd", "current_usd"]].apply(
        lambda s: max(float(s["delta_vs_baseline_usd"]), 0) * 2 + max(float(s["delta_vs_previous_usd"]), 0) + max(float(s["current_usd"]), 0) * 0.05,
        axis=1,
    )
    out["x_factor_rank"] = out.groupby("date_utc")["positive_spike_score"].rank(method="first", ascending=False).astype(int)
    out = out.sort_values(["date_utc", "x_factor_rank"])
    return out[columns]


def build_x_factor_narrative(xfactor_df):
    if xfactor_df is None or xfactor_df.empty:
        return "Cost Breakdown X Factor: No cost-breakdown contributor data was available."
    top = xfactor_df[xfactor_df["x_factor_rank"] == 1].copy()
    lines = ["Cost Breakdown X Factor — date-wise comparison:"]
    for _, r in top.iterrows():
        lines.append(
            f"- {r['date_utc']}: {r['component']} is the main X factor. "
            f"Current {money(r['current_usd'])}, baseline average {money(r['baseline_avg_usd'])}, "
            f"delta vs baseline {money(r['delta_vs_baseline_usd'])}, previous day delta {money(r['delta_vs_previous_usd'])}. "
            f"Reason: {r['x_factor_reason']}"
        )
    return "\n".join(lines)


def build_breach_summary_report(daily_df, budget, from_date, to_date):
    """Create breach summary table and narrative text."""
    if daily_df is None or daily_df.empty:
        return pd.DataFrame(), "**Breach summary:** No daily billing data available."
    breach = daily_df[daily_df["totalprice_usd"].astype(float) >= float(budget)].copy()
    if breach.empty:
        text = (
            f"**Breach summary ({len(daily_df)}-day window, {from_date.strftime('%b %d')}–{to_date.strftime('%b %d')}):**\n"
            f"No breach days were detected. All days remained below the daily budget of {money(budget, 2)}."
        )
        return pd.DataFrame(columns=["date", "total_cost_usd", "over_budget_by_usd"]), text
    rows = []
    for _, r in breach.iterrows():
        d_obj = datetime.strptime(str(r["date_utc"]), "%Y-%m-%d")
        date_label = d_obj.strftime("%b %d").replace(" 0", " ")
        rows.append({
            "date": date_label,
            "total_cost_usd": float(r["totalprice_usd"]),
            "over_budget_by_usd": float(r["totalprice_usd"]) - float(budget),
        })
    breach_summary_df = pd.DataFrame(rows)
    text_lines = [f"**Breach summary ({len(daily_df)}-day window, {from_date.strftime('%b %d').replace(' 0',' ')}–{to_date.strftime('%b %d').replace(' 0',' ')}):**"]
    for row in rows:
        text_lines.append(f"- {row['date']}: Total Cost {money(row['total_cost_usd'], 2)}, Over Budget By +{money(row['over_budget_by_usd'], 2).replace('$','')}")
    normal_days = daily_df[daily_df["totalprice_usd"].astype(float) < float(budget)]
    if not normal_days.empty:
        normal_avg = normal_days["totalprice_usd"].astype(float).mean()
        text_lines.append(f"\nNormal-day average is **{money(normal_avg, 2)}/day**. Breach days require review of cost-breakdown drivers rather than message count alone.")
    else:
        best_avg = daily_df.nsmallest(max(1, int(len(daily_df) * 0.25)), "totalprice_usd")["totalprice_usd"].astype(float).mean()
        text_lines.append(f"\nAll selected days crossed the budget. Best baseline-day average is **{money(best_avg, 2)}/day**, so RCA uses lowest-cost days as baseline and highest-cost days as spike days.")
    return breach_summary_df, "\n".join(text_lines)


def build_bad_day_phrase_narrative(bad_day_rca_df):
    """Create readable phrase-wise Bad Day RCA instead of table-style wording."""
    if bad_day_rca_df is None or bad_day_rca_df.empty:
        return "**Bad Day RCA Reasons:** No bad or spike day RCA reason was generated for this period."
    lines = ["**Bad Day RCA Reasons:**"]
    for _, r in bad_day_rca_df.iterrows():
        date_label = str(r.get("date_utc", ""))
        try:
            date_label = datetime.strptime(date_label, "%Y-%m-%d").strftime("%b %d").replace(" 0", " ")
        except Exception:
            pass
        over_budget = float(r.get("over_budget_by_usd", 0) or 0)
        total_cost = float(r.get("total_cost_usd", 0) or 0)
        msg = int(float(r.get("messages", 0) or 0))
        seg = int(float(r.get("segments", 0) or 0))
        seg_per_msg = float(r.get("segments_per_message", 0) or 0)
        reason = str(r.get("primary_reason", "")).strip()
        lines.append(
            f"- **{date_label}:** Total billing reached **{money(total_cost, 2)}**, which is **{money(over_budget, 2)} above budget**. "
            f"The day processed **{msg:,} messages** and **{seg:,} segments** with **{seg_per_msg:.2f} segments/message**. "
            f"Primary contributing signals: {reason}."
        )
    return "\n".join(lines)


def markdown_to_html_text(text_value):
    """Very small formatter for narrative text: bold markdown and bullets to HTML."""
    if not text_value:
        return ""
    escaped = html.escape(str(text_value))
    escaped = re.sub(r"\*\*(.*?)\*\*", r"<strong>\1</strong>", escaped)
    lines = escaped.splitlines()
    out = []
    in_ul = False
    for line in lines:
        if line.startswith("- "):
            if not in_ul:
                out.append("<ul>"); in_ul = True
            out.append(f"<li>{line[2:]}</li>")
        elif line.strip() == "":
            if in_ul:
                out.append("</ul>"); in_ul = False
            out.append("<br>")
        else:
            if in_ul:
                out.append("</ul>"); in_ul = False
            out.append(f"<p>{line}</p>")
    if in_ul:
        out.append("</ul>")
    return "\n".join(out)

def build_analyses(all_daily, all_senders, all_usage, all_monthly, all_details, budget, warning_level, threshold, from_date, to_date):
    daily_df = df_from_records(all_daily)
    sender_df = df_from_records(all_senders)
    usage_df = df_from_records(all_usage)
    monthly_df = df_from_records(all_monthly)
    details_df = df_from_records(all_details)

    if daily_df.empty:
        raise RuntimeError("No daily data returned from Twilio.")

    budget_df = daily_df.copy()
    budget_df["budget_usd"] = budget
    budget_df["warning_level_usd"] = warning_level
    budget_df["threshold_usd"] = threshold
    budget_df["variance_vs_budget_usd"] = budget_df["totalprice_usd"] - budget
    budget_df["budget_pct"] = budget_df["totalprice_usd"] / budget * 100 if budget else 0
    budget_df["status"] = budget_df["totalprice_usd"].apply(lambda x: "THRESHOLD BREACHED" if x >= threshold else ("WARNING" if x >= warning_level else "NORMAL"))

    good_bad_daily = classify_good_bad(daily_df, budget)
    metric_cols = ["totalprice_usd", "message_cost_usd", "messages", "segments", "segments_per_message", "unpriced", "message_cost_share_pct"]
    good_bad_kpi = good_bad_daily.groupby("day_type", as_index=False)[metric_cols].mean()

    # Cost breakdown from Usage API. Exclude totalprice from contributor total but keep it visible separately.
    if not usage_df.empty:
        cost_breakdown = usage_df.groupby(["date_utc", "component", "category", "description"], as_index=False)["billing_usd"].sum().sort_values(["date_utc", "billing_usd"], ascending=[True, False])
    else:
        cost_breakdown = pd.DataFrame()

    cost_xfactor_df = build_cost_breakdown_x_factor(usage_df, daily_df, budget)
    cost_xfactor_text = build_x_factor_narrative(cost_xfactor_df)

    breach_df = budget_df[budget_df["totalprice_usd"] >= budget].copy()
    breach_df = breach_df[["date_utc", "totalprice_usd", "budget_usd", "variance_vs_budget_usd", "messages", "segments", "message_cost_usd", "unpriced", "status"]]

    # Alert, sender, status, error and template analyses.
    if details_df.empty:
        alert_df = sender_analysis = error_df = template_df = pd.DataFrame()
        failed_df = details_df
    else:
        alert_df = details_df.groupby("alert_type", as_index=False).agg(
            messages=("message_sid", "count"),
            delivered=("status", lambda s: (s == "delivered").sum()),
            failed=("status", lambda s: s.isin(["failed", "undelivered"]).sum()),
            segments=("segments", "sum"),
            cost_usd=("message_price_usd", "sum"),
        )
        alert_df["success_rate_pct"] = alert_df.apply(lambda r: r["delivered"] / r["messages"] * 100 if r["messages"] else 0, axis=1)
        alert_df = alert_df.sort_values("cost_usd", ascending=False)

        sender_analysis = details_df.groupby(["date_utc", "from_number"], as_index=False).agg(
            messages=("message_sid", "count"),
            delivered=("status", lambda s: (s == "delivered").sum()),
            failed=("status", lambda s: s.isin(["failed", "undelivered"]).sum()),
            segments=("segments", "sum"),
            cost_usd=("message_price_usd", "sum"),
            unpriced=("message_price_usd", lambda s: (s == 0).sum()),
        ).sort_values(["date_utc", "cost_usd"], ascending=[True, False])

        failed_df = details_df[details_df["status"].isin(["failed", "undelivered"])].copy()
        if not failed_df.empty:
            failed_df["error_code"] = failed_df["error_code"].replace("", "No Error Code")
            failed_df["error_name"] = failed_df["error_code"].map(ERROR_CODE_MAP).fillna(failed_df["error_message"])
            error_df = failed_df.groupby(["error_code", "error_name"], as_index=False).agg(
                count=("message_sid", "count"),
                cost_impact_usd=("message_price_usd", "sum"),
                affected_numbers=("to_number", "nunique"),
                from_numbers=("from_number", "nunique"),
            ).sort_values("count", ascending=False)
        else:
            error_df = pd.DataFrame()

        template_df = details_df.groupby(["alert_type", "template"], as_index=False).agg(
            messages=("message_sid", "count"),
            failed=("status", lambda s: s.isin(["failed", "undelivered"]).sum()),
            segments=("segments", "sum"),
            cost_usd=("message_price_usd", "sum"),
        ).sort_values("messages", ascending=False)

    # Good vs bad driver delta.
    driver_delta = build_driver_delta(details_df, good_bad_daily)
    bad_day_rca = build_bad_day_rca(good_bad_daily, usage_df, details_df, budget)
    breach_summary_report, breach_summary_text = build_breach_summary_report(daily_df, budget, from_date, to_date)
    bad_day_phrase_text = build_bad_day_phrase_narrative(bad_day_rca)
    root_cause_df, recommendations_df, root_cause_text, recommendations_text = build_root_cause_and_recommendations(
        daily_df, good_bad_daily, usage_df, details_df, budget, from_date, to_date
    )

    current_value = float(daily_df.sort_values("date_utc").iloc[-1]["totalprice_usd"])
    latest_date = daily_df.sort_values("date_utc").iloc[-1]["date_utc"]
    summary = pd.DataFrame([
        {"metric": "Report period", "value": f"{from_date} to {to_date}"},
        {"metric": "Latest UTC date", "value": latest_date},
        {"metric": "Current Value USD", "value": current_value},
        {"metric": "Warning Level USD", "value": warning_level},
        {"metric": "Threshold USD", "value": threshold},
        {"metric": "Budget USD per day", "value": budget},
        {"metric": "Total Messages", "value": int(daily_df["messages"].sum())},
        {"metric": "Total Segments", "value": int(daily_df["segments"].sum())},
        {"metric": "Total Message Cost USD", "value": float(daily_df["message_cost_usd"].sum())},
        {"metric": "Total Billing USD using totalprice", "value": float(daily_df["totalprice_usd"].sum())},
        {"metric": "Breach Days", "value": int((daily_df["totalprice_usd"] >= budget).sum())},
    ])

    return {
        "Report Summary": summary,
        "Daily SMS Billing Summary": daily_df,
        "Budget Overview": budget_df,
        "Cost Breakdown": cost_breakdown,
        "Cost Breakdown X Factor": cost_xfactor_df,
        "Breach Analysis": breach_df,
        "Breach Summary Report": breach_summary_report,
        "Good Bad Day Daily": good_bad_daily,
        "Good Bad KPI Comparison": good_bad_kpi,
        "Bad Day RCA Reasons": bad_day_rca,
        "Good Bad Driver Delta": driver_delta,
        "Root Cause Factors": root_cause_df,
        "Recommended Next Steps": recommendations_df,
        "RCA Narrative": pd.DataFrame({"RCA Narrative": [root_cause_text + "\n\n" + breach_summary_text + "\n\n" + bad_day_phrase_text + "\n\n" + cost_xfactor_text + "\n\n" + recommendations_text]}),
        "Sender From Number Summary": sender_analysis,
        "Alert Type Analysis": alert_df,
        "Template Body Analysis": template_df,
        "Error Code Analysis": error_df,
        "Failed Message Details": failed_df,
        "Message Details": details_df,
        "Daily Sender Summary Raw": sender_df,
        "Usage Billing Raw": usage_df,
        "Monthly Billing Raw": monthly_df,
        "_root_cause_text": root_cause_text,
        "_breach_summary_text": breach_summary_text,
        "_bad_day_phrase_text": bad_day_phrase_text,
        "_recommendations_text": recommendations_text,
        "_cost_xfactor_text": cost_xfactor_text,
    }


def build_driver_delta(details_df, good_bad_daily):
    if details_df.empty or good_bad_daily.empty:
        return pd.DataFrame()
    bad_dates = set(good_bad_daily[good_bad_daily["day_type"].str.contains("Bad|Spike", case=False, regex=True)]["date_utc"])
    good_dates = set(good_bad_daily[good_bad_daily["day_type"].str.contains("Good|Baseline", case=False, regex=True)]["date_utc"])
    if not bad_dates or not good_dates:
        return pd.DataFrame()
    df = details_df.copy()
    df["driver_day_type"] = df["date_utc"].apply(lambda d: "Bad/Spike" if d in bad_dates else ("Good/Baseline" if d in good_dates else "Other"))
    rows = []
    for dim in ["alert_type", "from_number", "template", "status", "error_code"]:
        agg = df[df["driver_day_type"].isin(["Bad/Spike", "Good/Baseline"])].groupby(["driver_day_type", dim], dropna=False).agg(
            messages=("message_sid", "count"), segments=("segments", "sum"), cost_usd=("message_price_usd", "sum")
        ).reset_index()
        bad = agg[agg["driver_day_type"] == "Bad/Spike"].rename(columns={"messages": "bad_messages", "segments": "bad_segments", "cost_usd": "bad_cost_usd"})
        good = agg[agg["driver_day_type"] == "Good/Baseline"].rename(columns={"messages": "good_messages", "segments": "good_segments", "cost_usd": "good_cost_usd"})
        merged = bad[[dim, "bad_messages", "bad_segments", "bad_cost_usd"]].merge(good[[dim, "good_messages", "good_segments", "good_cost_usd"]], on=dim, how="left").fillna(0)
        merged["dimension"] = dim
        merged = merged.rename(columns={dim: "value"})
        merged["message_delta"] = merged["bad_messages"] - merged["good_messages"]
        merged["cost_delta_usd"] = merged["bad_cost_usd"] - merged["good_cost_usd"]
        rows.append(merged[["dimension", "value", "bad_messages", "good_messages", "message_delta", "bad_segments", "good_segments", "bad_cost_usd", "good_cost_usd", "cost_delta_usd"]])
    return pd.concat(rows, ignore_index=True).sort_values(["cost_delta_usd", "message_delta"], ascending=False).head(300)


def component_total_for_date(usage_df, date_utc, component):
    if usage_df.empty:
        return 0.0
    subset = usage_df[(usage_df["date_utc"] == date_utc) & (usage_df["component"] == component)]
    return float(subset["billing_usd"].sum()) if not subset.empty else 0.0


def build_bad_day_rca(good_bad_daily, usage_df, details_df, budget):
    rows = []
    baseline = good_bad_daily[good_bad_daily["day_type"].str.contains("Good|Baseline", case=False, regex=True)]
    if baseline.empty:
        baseline = good_bad_daily
    base_msg = baseline["messages"].mean()
    base_seg_ratio = baseline["segments_per_message"].mean()
    base_total = baseline["totalprice_usd"].mean()
    base_message_cost = baseline["message_cost_usd"].mean()
    for _, r in good_bad_daily.iterrows():
        if not re.search("Bad|Spike", str(r["day_type"]), re.I):
            continue
        date_utc = r["date_utc"]
        reasons = []
        msg_delta = r["messages"] - base_msg
        seg_delta = r["segments_per_message"] - base_seg_ratio
        total_delta = r["totalprice_usd"] - base_total
        msg_cost_delta = r["message_cost_usd"] - base_message_cost
        non_message = r["totalprice_usd"] - r["message_cost_usd"]
        if msg_delta > max(base_msg * 0.10, 100):
            reasons.append(f"More messages than baseline: +{msg_delta:,.0f} messages")
        if seg_delta > 0.10:
            reasons.append(f"Longer SMS/more segments: {r['segments_per_message']:.2f} segments/message vs baseline {base_seg_ratio:.2f}")
        if msg_cost_delta > max(base_message_cost * 0.10, 10):
            reasons.append(f"Message-resource cost increased by {money(msg_cost_delta)} vs baseline")
        if non_message > r["message_cost_usd"]:
            reasons.append(f"Non-message Twilio billing components are high: {money(non_message)}")
        for component in ["experiment-india-sms charges", "SMS Carrier Fees", "Phone Number Fees", "A2P Registration Fees", "SMS Pumping Protection", "Other Twilio Charges"]:
            value = component_total_for_date(usage_df, date_utc, component)
            if value >= 1.0:
                reasons.append(f"{component} contributed {money(value)}")
        if not details_df.empty:
            day_details = details_df[details_df["date_utc"] == date_utc]
            if not day_details.empty:
                top_alert = day_details.groupby("alert_type")["message_sid"].count().sort_values(ascending=False).head(1)
                top_sender = day_details.groupby("from_number")["message_sid"].count().sort_values(ascending=False).head(1)
                failed_count = int(day_details["status"].isin(["failed", "undelivered"]).sum())
                if not top_alert.empty:
                    reasons.append(f"Top alert type: {top_alert.index[0]} with {int(top_alert.iloc[0]):,} messages")
                if not top_sender.empty:
                    reasons.append(f"Top From number: {top_sender.index[0]} with {int(top_sender.iloc[0]):,} messages")
                if failed_count > 0:
                    reasons.append(f"Failed/undelivered messages: {failed_count:,}")
        if not reasons:
            reasons.append("Cost breached budget, but no single dominant driver crossed RCA rule")
        rows.append({
            "date_utc": date_utc,
            "day_type": r["day_type"],
            "total_cost_usd": r["totalprice_usd"],
            "budget_usd": budget,
            "over_budget_by_usd": r["totalprice_usd"] - budget,
            "messages": r["messages"],
            "segments": r["segments"],
            "segments_per_message": r["segments_per_message"],
            "message_cost_usd": r["message_cost_usd"],
            "primary_reason": "; ".join(reasons[:8]),
        })
    return pd.DataFrame(rows)


def component_range_text(usage_df, component):
    if usage_df.empty:
        return "no data"
    comp_daily = usage_df[usage_df["component"] == component].groupby("date_utc")["billing_usd"].sum()
    if comp_daily.empty:
        return "no data"
    return f"{money(comp_daily.min())} to {money(comp_daily.max())}"


def build_root_cause_and_recommendations(daily_df, good_bad_daily, usage_df, details_df, budget, from_date, to_date):
    breach = daily_df[daily_df["totalprice_usd"] >= budget].copy()
    baseline = good_bad_daily[good_bad_daily["day_type"].str.contains("Good|Baseline|Good Day", case=False, regex=True)]
    normal_avg = baseline["totalprice_usd"].mean() if not baseline.empty else daily_df["totalprice_usd"].mean()

    components = []
    if not usage_df.empty:
        comp = usage_df[usage_df["component"] != "Total Price"].groupby("component", as_index=False)["billing_usd"].sum().sort_values("billing_usd", ascending=False)
        components = comp.head(5).to_dict("records")

    factors = []
    if components:
        for i, row in enumerate(components[:3], 1):
            comp_name = row["component"]
            factors.append({
                "factor_no": i,
                "factor": comp_name,
                "finding": f"{comp_name} ranged from {component_range_text(usage_df, comp_name)} during the selected window and contributed {money(row['billing_usd'])} total.",
                "why_it_matters": "This billing category explains why final daily bill can be higher than message-resource cost. Validate whether this is expected Twilio billing, one-time charge, or experiment/campaign traffic.",
            })
    if len(factors) < 3 and not details_df.empty:
        top_alert = details_df.groupby("alert_type", as_index=False).agg(messages=("message_sid", "count"), cost_usd=("message_price_usd", "sum")).sort_values("messages", ascending=False).head(1)
        if not top_alert.empty:
            factors.append({
                "factor_no": len(factors) + 1,
                "factor": f"High alert volume: {top_alert.iloc[0]['alert_type']}",
                "finding": f"This alert type sent {int(top_alert.iloc[0]['messages']):,} messages with message-resource cost {money(top_alert.iloc[0]['cost_usd'])}.",
                "why_it_matters": "A noisy alert type can create message and segment growth on bad days.",
            })
    while len(factors) < 3:
        factors.append({
            "factor_no": len(factors) + 1,
            "factor": "Additional Twilio surcharge or traffic mix",
            "finding": "Review Usage Billing Raw and Good Bad Driver Delta to confirm the remaining gap.",
            "why_it_matters": "Twilio final cost can include categories not visible in message price alone.",
        })

    root_cause_df = pd.DataFrame(factors)

    breach_summary = []
    for _, r in breach.iterrows():
        d = datetime.strptime(r["date_utc"], "%Y-%m-%d").strftime("%b %-d") if os.name != "nt" else datetime.strptime(r["date_utc"], "%Y-%m-%d").strftime("%b %#d")
        breach_summary.append({"date": d, "total_cost_usd": r["totalprice_usd"], "over_budget_by_usd": r["totalprice_usd"] - budget})

    recs = [
        {"priority": "High", "recommended_next_step": "Confirm with the development/application team whether top variable billing categories such as experiment-india-sms, campaign, or feature-flag traffic are expected."},
        {"priority": "High", "recommended_next_step": "Review whether the $160 daily threshold should exclude permanent overhead such as SMS carrier fees, phone-number fees, A2P fees, or support plan charges."},
        {"priority": "Medium", "recommended_next_step": "Validate the highest-cost From numbers and alert types. Tune noisy alert templates and reduce duplicate notifications where possible."},
        {"priority": "Medium", "recommended_next_step": "Review failed and undelivered SMS error codes. Clean invalid numbers, blocked recipients, landlines, and unreachable destinations before sending."},
        {"priority": "Medium", "recommended_next_step": "Separate one-time charges from operational SMS budget so daily operational review compares only recurring message traffic and recurring messaging fees."},
    ]
    recommendations_df = pd.DataFrame(recs)

    factor_lines = []
    for f in factors[:3]:
        factor_lines.append(f"{f['factor_no']}. {f['factor']} — {f['finding']} {f['why_it_matters']}")
    root_cause_text = "Root cause — 3 contributing factors:\n" + "\n".join(factor_lines)
    if breach_summary:
        root_cause_text += f"\n\nBreach summary ({len(daily_df)}-day window, {from_date.strftime('%b %-d') if os.name != 'nt' else from_date.strftime('%b %#d')}–{to_date.strftime('%b %-d') if os.name != 'nt' else to_date.strftime('%b %#d')}):"
        for row in breach_summary:
            root_cause_text += f"\n- {row['date']}: Total Cost {money(row['total_cost_usd'], 2)}, Over Budget By {money(row['over_budget_by_usd'], 2)}"
    root_cause_text += f"\n\nNormal-day average is {money(normal_avg, 2)}/day. Days exceed {money(budget, 2)} when surcharge categories, higher message volume, longer segments, or failed/undelivered traffic increase." 
    recommendations_text = "Recommended next steps:\n" + "\n".join([f"{i+1}. {r['recommended_next_step']}" for i, r in enumerate(recs)])
    return root_cause_df, recommendations_df, root_cause_text, recommendations_text


def df_to_html_table(df, max_rows=None):
    if df is None or df.empty:
        return "<p>No data available.</p>"
    show = df.head(max_rows).copy() if max_rows else df.copy()
    fmt = {}
    for col in show.columns:
        lc = col.lower()
        if "usd" in lc or "billing" in lc or "price" in lc or "cost" in lc or "budget" in lc:
            fmt[col] = lambda x: money(x) if isinstance(x, (int, float, Decimal)) else html.escape(str(x))
        elif "pct" in lc or lc.endswith("%"):
            fmt[col] = lambda x: f"{float(x):,.2f}%" if isinstance(x, (int, float, Decimal)) else html.escape(str(x))
    return show.to_html(index=False, classes="table", escape=True, formatters=fmt)


def write_excel(output_file, report):
    # Single Excel workbook with ordered tabs. Hidden/internal text keys are excluded.
    preferred_order = [
        "Report Summary",
        "Daily SMS Billing Summary",
        "Budget Overview",
        "Cost Breakdown",
        "Cost Breakdown X Factor",
        "Breach Analysis",
        "Breach Summary Report",
        "Good Bad Day Daily",
        "Good Bad KPI Comparison",
        "Bad Day RCA Reasons",
        "Good Bad Driver Delta",
        "RCA Narrative",
        "Root Cause Factors",
        "Recommended Next Steps",
        "Sender From Number Summary",
        "Alert Type Analysis",
        "Template Body Analysis",
        "Error Code Analysis",
        "Failed Message Details",
        "Message Details",
        "Daily Sender Summary Raw",
        "Usage Billing Raw",
        "Monthly Billing Raw",
    ]
    display_report = {}
    for name in preferred_order:
        if name in report and not name.startswith("_"):
            display_report[name] = report[name]
    for name, df in report.items():
        if not name.startswith("_") and name not in display_report:
            display_report[name] = df
    with pd.ExcelWriter(output_file, engine="xlsxwriter") as writer:
        wb = writer.book
        header_fmt = wb.add_format({"bold": True, "font_color": "white", "bg_color": "#1F4E78", "border": 1})
        money_fmt = wb.add_format({"num_format": "$#,##0.0000"})
        percent_fmt = wb.add_format({"num_format": "0.00%"})
        for sheet, df in display_report.items():
            safe = sheet[:31]
            if df is None or df.empty:
                df = pd.DataFrame({"info": ["No data available"]})
            df.to_excel(writer, sheet_name=safe, index=False)
            ws = writer.sheets[safe]
            rows, cols = df.shape
            ws.freeze_panes(1, 0)
            ws.autofilter(0, 0, max(rows, 1), max(cols - 1, 0))
            for c, col in enumerate(df.columns):
                ws.write(0, c, col, header_fmt)
                width = min(max(len(str(col)) + 4, 14), 55)
                if col in {"body", "template", "primary_reason", "finding", "why_it_matters", "recommended_next_step"}:
                    width = 70
                fmt = None
                lc = str(col).lower()
                if "usd" in lc or "billing" in lc or "cost" in lc or "price" in lc or "budget" in lc:
                    fmt = money_fmt
                elif "pct" in lc:
                    fmt = percent_fmt
                ws.set_column(c, c, width, fmt)
            if safe == "RCA Narrative":
                ws.set_column(0, 0, 140)
                ws.set_row(1, 260)
                wrap_fmt = wb.add_format({"text_wrap": True, "valign": "top", "font_size": 11})
                ws.write(1, 0, str(df.iloc[0, 0]), wrap_fmt)


def write_html(output_file, report, budget, warning_level, threshold):
    daily = report["Daily SMS Billing Summary"]
    current = float(daily.sort_values("date_utc").iloc[-1]["totalprice_usd"])
    latest_date = daily.sort_values("date_utc").iloc[-1]["date_utc"]
    status = "THRESHOLD BREACHED" if current >= threshold else ("WARNING" if current >= warning_level else "NORMAL")
    alert_class = "critical" if current >= threshold else ("warning" if current >= warning_level else "ok")

    fig1 = go.Figure()
    fig1.add_trace(go.Bar(x=daily["date_utc"], y=daily["totalprice_usd"], name="Total Price USD"))
    fig1.add_trace(go.Scatter(x=daily["date_utc"], y=[budget] * len(daily), mode="lines+markers", name="Budget USD", line=dict(color="red", dash="dash")))
    fig1.update_layout(title="Budget USD vs Per-Day Total Billing", template="plotly_white", xaxis_title="UTC Date", yaxis_title="USD")
    chart1 = fig1.to_html(full_html=False, include_plotlyjs="cdn")

    good_bad = report["Good Bad Day Daily"]
    fig2 = px.bar(good_bad, x="date_utc", y="totalprice_usd", color="day_type", title="Good Day vs Bad Day Cost", template="plotly_white", color_discrete_map={"Good Day": "#2E7D32", "Bad Day": "#C62828", "Good/Baseline Day": "#2E7D32", "Bad/Spike Day": "#C62828", "Normal Day": "#607D8B"})
    fig2.update_layout(plot_bgcolor="#FFFFFF", paper_bgcolor="#FFFFFF", font=dict(color="#263238"))
    chart2 = fig2.to_html(full_html=False, include_plotlyjs=False)

    xfactor = report.get("Cost Breakdown X Factor", pd.DataFrame())
    if not xfactor.empty:
        top_x = xfactor[xfactor["x_factor_rank"] == 1].copy()
        fig3 = px.bar(top_x, x="date_utc", y="delta_vs_baseline_usd", color="component", title="Date-wise Cost Breakdown X Factor", template="plotly_white", hover_data=["current_usd", "baseline_avg_usd", "delta_vs_previous_usd", "over_budget_by_usd"])
        fig3.update_layout(plot_bgcolor="#FFFFFF", paper_bgcolor="#FFFFFF", font=dict(color="#263238"), xaxis_title="UTC Date", yaxis_title="Delta vs Baseline USD")
        chart3 = fig3.to_html(full_html=False, include_plotlyjs=False)
    else:
        chart3 = ""

    if "Cost Breakdown" in report and not report["Cost Breakdown"].empty:
        cb = report["Cost Breakdown"].copy()
        cb = cb[cb["component"] != "Total Price"]
        cb_top = cb.groupby(["date_utc", "component"], as_index=False)["billing_usd"].sum()
        fig4 = px.bar(cb_top, x="date_utc", y="billing_usd", color="component", title="Daily Cost Breakdown by Component", template="plotly_white")
        fig4.update_layout(plot_bgcolor="#FFFFFF", paper_bgcolor="#FFFFFF", font=dict(color="#263238"), xaxis_title="UTC Date", yaxis_title="Billing USD")
        chart4 = fig4.to_html(full_html=False, include_plotlyjs=False)
    else:
        chart4 = ""

    html_doc = f"""
<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>Twilio FinOps RCA Report</title>
<style>
body {{ font-family: "Segoe UI", Arial, sans-serif; margin: 0; background: #EEF2F6; color: #1F2933; }}
.header {{ background: linear-gradient(135deg, #0B1F33 0%, #123C69 55%, #1D70A2 100%); color: white; padding: 28px 34px; box-shadow: 0 8px 22px rgba(0,0,0,0.18); }}
h1 {{ margin: 0; color: #FFFFFF; font-size: 30px; letter-spacing: 0.2px; }}
h2 {{ color: #0B1F33; border-bottom: 2px solid #D7DEE8; padding-bottom: 7px; margin-top: 0; }}
h3 {{ color: #123C69; margin-bottom: 8px; }}
.container {{ padding: 22px 28px; }}
.card {{ background: #FFFFFF; border-radius: 14px; padding: 18px; margin: 18px 0; box-shadow: 0 6px 18px rgba(31,41,51,0.10); border: 1px solid #E3E8EF; }}
.alert-box {{ border-left: 8px solid #1D70A2; background: #F4F8FC; padding: 16px 20px; border-radius: 12px; }}
.alert-box.warning {{ border-left-color: #F59E0B; background: #FFF7E6; }}
.alert-box.critical {{ border-left-color: #C62828; background: #FFF0F0; }}
.alert-box.ok {{ border-left-color: #2E7D32; background: #ECF8F0; }}
.table {{ border-collapse: collapse; width: 100%; font-size: 13px; background: #FFFFFF; }}
.table th {{ background: #0B1F33; color: #FFFFFF; padding: 9px; text-align: left; position: sticky; top: 0; }}
.table td {{ border-bottom: 1px solid #E5E7EB; padding: 8px; vertical-align: top; }}
.table tr:nth-child(even) {{ background: #F7FAFC; }}
.table tr:hover {{ background: #EEF6FF; }}
pre {{ white-space: pre-wrap; font-family: "Segoe UI", Arial, sans-serif; font-size: 15px; line-height: 1.55; }}
.narrative-block {{ font-size: 15px; line-height: 1.58; color: #2F3A45; }}
.narrative-block p {{ margin: 8px 0; }}
.narrative-block ul {{ margin-top: 6px; margin-bottom: 12px; }}
.narrative-block li {{ margin-bottom: 7px; }}
.kpi-note {{ color: #52616B; font-size: 13px; }}
</style>
</head>
<body>
<div class="header"><h1>Twilio FinOps RCA Executive RCA Report</h1><div class="kpi-note">Budget, cost breakdown X-factor, good/bad day RCA, sender, alert type and failed-message analysis</div></div>
<div class="container">
<div class="card alert-box {alert_class}">
<h2>Alert: Twilio cost increasing to {money(warning_level, 2)} per/day</h2>
<ul>
<li><strong>Current Value:</strong> {money(current)} &lt;- today usage as of UTC date {latest_date}</li>
<li><strong>Warning Level:</strong> {money(warning_level)} (95% of daily limit)</li>
<li><strong>Threshold:</strong> {money(threshold)}</li>
<li><strong>Status:</strong> {status}</li>
</ul>
</div>
<div class="card"><h2>Report Summary</h2>{df_to_html_table(report['Report Summary'])}</div>
<div class="card"><h2><strong>Root cause and recommended next steps</strong></h2>
<div class="narrative-block">{markdown_to_html_text(report['_root_cause_text'])}</div>
<div class="narrative-block">{markdown_to_html_text(report.get('_breach_summary_text', ''))}</div>
<div class="narrative-block">{markdown_to_html_text(report.get('_bad_day_phrase_text', ''))}</div>
<div class="narrative-block">{markdown_to_html_text(report.get('_cost_xfactor_text', ''))}</div>
<div class="narrative-block">{markdown_to_html_text(report['_recommendations_text'])}</div>
</div>
<div class="card"><h2>Executive Graphs</h2>{chart1}{chart2}{chart3}{chart4}</div>
<div class="card"><h2>Daily SMS Billing Summary</h2>{df_to_html_table(report['Daily SMS Billing Summary'])}</div>
<div class="card"><h2>Budget Overview</h2>{df_to_html_table(report['Budget Overview'])}</div>
<div class="card"><h2>Breach Analysis</h2>{df_to_html_table(report['Breach Analysis'])}</div>
<div class="card"><h2><strong>Breach Summary Report</strong></h2><div class="narrative-block">{markdown_to_html_text(report.get('_breach_summary_text', ''))}</div>{df_to_html_table(report.get('Breach Summary Report', pd.DataFrame()))}</div>
<div class="card"><h2>Good Bad Day Daily</h2>{df_to_html_table(report['Good Bad Day Daily'])}</div>
<div class="card"><h2>Good Bad KPI Comparison</h2>{df_to_html_table(report['Good Bad KPI Comparison'])}</div>
<div class="card"><h2><strong>Bad Day RCA Reasons</strong></h2><div class="narrative-block">{markdown_to_html_text(report.get('_bad_day_phrase_text', ''))}</div></div>
<div class="card"><h2>Good Bad Driver Delta</h2>{df_to_html_table(report['Good Bad Driver Delta'], max_rows=200)}</div>
<div class="card"><h2>Root Cause Factors</h2>{df_to_html_table(report['Root Cause Factors'])}</div>
<div class="card"><h2>Recommended Next Steps</h2>{df_to_html_table(report['Recommended Next Steps'])}</div>
<div class="card"><h2>Cost Breakdown X Factor</h2><p class="kpi-note">Each cost-breakdown field is compared date-wise against previous day and baseline average. Rank 1 is the X factor for that date.</p>{df_to_html_table(report['Cost Breakdown X Factor'], max_rows=500)}</div>
<div class="card"><h2>Cost Breakdown</h2>{df_to_html_table(report['Cost Breakdown'], max_rows=500)}</div>
<div class="card"><h2>Sender / From Number Summary</h2>{df_to_html_table(report['Sender From Number Summary'], max_rows=500)}</div>
<div class="card"><h2>Alert Type Analysis</h2>{df_to_html_table(report['Alert Type Analysis'])}</div>
<div class="card"><h2>Error Code Analysis</h2>{df_to_html_table(report['Error Code Analysis'])}</div>
<div class="card"><h2>Failed Message Details with Body</h2>{df_to_html_table(report['Failed Message Details'], max_rows=1000)}</div>
</div>
</body>
</html>
"""
    Path(output_file).write_text(html_doc, encoding="utf-8")


def write_csv_exports(prefix, report):
    for name, df in report.items():
        if name.startswith("_") or df is None or not isinstance(df, pd.DataFrame):
            continue
        safe = name.lower().replace(" ", "_").replace("/", "_")
        df.to_csv(f"{prefix}_{safe}.csv", index=False, encoding="utf-8-sig")


def print_console_summary(daily_df):
    print("\nDAILY SMS AND TOTAL BILLING SUMMARY\n")
    cols = ["date_utc", "active_senders", "messages", "segments", "message_cost_usd", "unpriced", "totalprice_usd", "sms_diff", "sms_pct", "billing_diff_usd", "billing_pct"]
    show = daily_df[cols].copy()
    show["message_cost_usd"] = show["message_cost_usd"].apply(lambda x: f"{float(x):.5f}")
    show["totalprice_usd"] = show["totalprice_usd"].apply(lambda x: f"{float(x):.5f} USD")
    print(show.to_string(index=False))


def parse_args():
    parser = argparse.ArgumentParser(description="Twilio multi-date FinOps RCA report")
    parser.add_argument("--from-date", help="UTC start date YYYY-MM-DD")
    parser.add_argument("--to-date", help="UTC end date YYYY-MM-DD")
    parser.add_argument("--days", type=int, default=None, help="Last N days if from/to date not provided")
    parser.add_argument("--budget", type=float, default=160.0, help="Daily budget USD")
    parser.add_argument("--warning-level", type=float, default=160.0, help="Warning level USD")
    parser.add_argument("--threshold", type=float, default=175.0, help="Critical threshold USD")
    parser.add_argument("--batch-size", type=int, default=1000, help="Twilio message fetch batch/page size")
    parser.add_argument("--output-dir", default=".", help="Output directory")
    parser.add_argument("--no-subaccounts", action="store_true", help="Do not include active subaccounts")
    parser.add_argument("--export-csv", action="store_true", help="Optional: also export separate CSV files. Default is single Excel workbook + HTML only")
    return parser.parse_args()


def main():
    args = parse_args()
    master_sid = os.environ.get("TWILIO_ACCOUNT_SID", "").strip()
    auth_token = os.environ.get("TWILIO_AUTH_TOKEN", "").strip()
    if not master_sid or not auth_token:
        print("Set TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN in environment or .env file.", file=sys.stderr)
        return 2
    if not master_sid.startswith("AC"):
        print("TWILIO_ACCOUNT_SID appears invalid. A Twilio Account SID normally begins with AC.", file=sys.stderr)
        return 2

    today_utc = datetime.now(timezone.utc).date()
    if args.from_date and args.to_date:
        from_date = datetime.strptime(args.from_date, "%Y-%m-%d").date()
        to_date = datetime.strptime(args.to_date, "%Y-%m-%d").date()
    else:
        days = args.days or 7
        to_date = today_utc
        from_date = to_date - timedelta(days=days - 1)

    if from_date > to_date:
        print("From Date cannot be after To Date.", file=sys.stderr)
        return 2
    if to_date > today_utc:
        print(f"To Date cannot be later than {today_utc} UTC.", file=sys.stderr)
        return 2
    if (to_date - from_date).days + 1 > 31:
        print("Detailed report is limited to 31 inclusive days per run.", file=sys.stderr)
        return 2

    include_subaccounts = not args.no_subaccounts and read_bool_env("TWILIO_INCLUDE_SUBACCOUNTS", True)
    requested_dates = list(date_range(from_date, to_date))

    print("\nREPORT CONFIGURATION")
    print(f"From date UTC       : {from_date}")
    print(f"To date UTC         : {to_date}")
    print(f"Budget USD          : {args.budget}")
    print(f"Warning Level USD   : {args.warning_level}")
    print(f"Threshold USD       : {args.threshold}")
    print(f"Batch size          : {args.batch_size}")
    print(f"Include subaccounts : {include_subaccounts}")

    try:
        master_client = create_twilio_client(master_sid, auth_token)
        month_query_start = from_date.replace(day=1)
        next_month = (to_date.replace(day=28) + timedelta(days=4)).replace(day=1)
        month_query_end = next_month - timedelta(days=1)

        all_daily, all_senders, all_usage, all_monthly, all_details = [], [], [], [], []
        print(f"\nCollecting monthly billing records from {month_query_start} through {month_query_end}...")
        all_monthly = collect_monthly_usage(master_client, month_query_start, month_query_end, include_subaccounts)

        for report_date in requested_dates:
            print(f"\nCollecting Twilio data for {report_date} UTC...")
            sender_rows, details = collect_messages(master_sid, auth_token, report_date, include_subaccounts, batch_size=args.batch_size)
            usage_rows = collect_usage(master_client, report_date, include_subaccounts)
            all_daily.append(daily_summary(report_date, sender_rows, usage_rows))
            all_senders.extend(sender_rows)
            all_usage.extend(usage_rows)
            all_details.extend(details)

    except TwilioRestException as exc:
        print(f"\nTwilio API error {exc.status}: {exc.msg}", file=sys.stderr)
        if getattr(exc, "code", None):
            print(f"Twilio error code: {exc.code}", file=sys.stderr)
        return 1
    except requests.exceptions.SSLError as exc:
        print(f"\nSSL certificate verification failed: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"\nUnable to build report: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    add_daily_changes(all_daily)
    report = build_analyses(all_daily, all_senders, all_usage, all_monthly, all_details, args.budget, args.warning_level, args.threshold, from_date, to_date)
    print_console_summary(report["Daily SMS Billing Summary"])
    print("\n" + report["_root_cause_text"])
    print("\n" + report["_recommendations_text"])

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    prefix = out_dir / f"twilio_finops_rca_{from_date}_to_{to_date}"
    xlsx_file = str(prefix) + ".xlsx"
    html_file = str(prefix) + ".html"
    write_excel(xlsx_file, report)
    write_html(html_file, report, args.budget, args.warning_level, args.threshold)
    if args.export_csv:
        write_csv_exports(str(prefix), report)

    print("\nFILES CREATED")
    print(os.path.abspath(xlsx_file))
    print(os.path.abspath(html_file))
    if args.export_csv:
        print(f"CSV exports prefix: {os.path.abspath(str(prefix))}_*.csv")
    else:
        print("CSV exports skipped. Use --export-csv only if separate CSV files are required.")
    print("\nReport completed successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
