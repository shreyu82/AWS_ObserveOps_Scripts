#!/usr/bin/env python3
"""Twilio Executive SMS Cost RCA

Fetches multi-day Twilio Usage and outbound Message records, compares each day
with the prior selected day, identifies sender/template/segment/error drivers,
and creates a dark-mode HTML executive report plus a detailed Excel workbook.

Important: Twilio Usage categories overlap. `totalprice` is used as the only
authoritative daily bill. Category deltas are explanatory and are never summed.
"""
from __future__ import annotations

import csv
import hashlib
import html
import os
import re
import sys
from collections import defaultdict
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Iterable

from dotenv import load_dotenv

load_dotenv()

try:
    import requests
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter
    from openpyxl.worksheet.table import Table, TableStyleInfo
    from twilio.base.exceptions import TwilioRestException
    from twilio.http.http_client import TwilioHttpClient
    from twilio.rest import Client
except ImportError as exc:
    print("Install dependencies: python -m pip install -r requirements.txt", file=sys.stderr)
    raise SystemExit(2) from exc


NUMBER_MAP = {
 "+16418475654":("US","RC","Test"), "+18125778654":("US","NOC","NOC"),
 "+18125778658":("US","RC","Prod"), "+447446461351":("UK","RC","Test"),
 "+447401801351":("UK","RC","Staging"), "+447426741351":("UK","RC","Prod"),
 "+61468159357":("AU","RC","Test"), "+61468159356":("AU","RC","Staging"),
 "+61468159350":("AU","RC","Prod"), "+18125778665":("US","TVM","Prod"),
 "+18125778649":("US","TVM","Test")}
def number_meta(number):
    normalized=("+" if str(number or "").strip().startswith("+") else "")+re.sub(r"\D","",str(number or ""))
    country,app,environment=NUMBER_MAP.get(normalized,("Unmapped","Unmapped","Unmapped"))
    return {"mapped_phone_number":normalized,"country":country,"app":app,"environment":environment}

def dec(value: Any) -> Decimal:
    try:
        return Decimal(str(value or "0"))
    except (InvalidOperation, ValueError, TypeError):
        return Decimal("0")


def spend(value: Any) -> Decimal:
    return abs(dec(value))


def pct(current: Any, previous: Any) -> str:
    current, previous = dec(current), dec(previous)
    if previous == 0:
        return "0.00%" if current == 0 else "NEW"
    return f"{((current - previous) / abs(previous) * 100):+.2f}%"


def date_range(start_date: date, end_date: date) -> Iterable[date]:
    while start_date <= end_date:
        yield start_date
        start_date += timedelta(days=1)


def read_date(label: str, default: date) -> date:
    while True:
        value = input(f"{label} [{default.isoformat()}]: ").strip()
        if not value:
            return default
        try:
            return datetime.strptime(value, "%Y-%m-%d").date()
        except ValueError:
            print("Use YYYY-MM-DD.")


def env_bool(name: str, default: bool) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "y", "on"}


def normalize_body(body: str) -> tuple[str, str]:
    text = re.sub(r"https?://\S+", "<URL>", str(body or ""), flags=re.I)
    text = re.sub(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}", "<EMAIL>", text)
    text = re.sub(r"\b\d{4,}\b", "<NUMBER>", text)
    text = re.sub(r"\b[0-9A-Fa-f]{12,}\b", "<ID>", text)
    text = re.sub(r"\s+", " ", text).strip()
    return hashlib.sha256(text.encode()).hexdigest()[:12], text[:220]


def category_info(category: Any, api_description: Any) -> dict[str, str]:
    """Translate raw Twilio categories into management-friendly language."""
    raw = str(category or "").strip().lower()
    fallback = str(api_description or category or "Other Twilio usage")
    mapping = {
        "channels": ("Messaging Roll-up", "Total Messaging and Channel Usage", "High-level messaging total that can overlap with SMS detail categories.", "Overall movement only; do not add to child rows."),
        "sms": ("SMS Roll-up", "Total SMS Usage, Inbound and Outbound", "Consolidated SMS activity across directions and sender types.", "Use outbound/inbound and sender rows for exact cause."),
        "sms-outbound": ("SMS Traffic", "Outbound SMS Segment Charges", "Charges for SMS sent from Twilio numbers, driven by billable segments, destination rates, and carrier pricing.", "Primary category for outbound volume or segment increases."),
        "sms-outbound-longcode": ("SMS Sender Type", "Outbound SMS Sent Using Standard Long-Code Numbers", "Detailed outbound SMS traffic sent from standard local or long-code numbers.", "Subset of outbound SMS; do not add separately."),
        "sms-inbound": ("SMS Traffic", "Inbound SMS Segment Charges", "Charges for SMS received by Twilio numbers.", "Review if inbound activity changed materially."),
        "sms-inbound-longcode": ("SMS Sender Type", "Inbound SMS Received on Standard Long-Code Numbers", "Detailed inbound SMS received on local or long-code numbers.", "Subset of inbound SMS; do not add separately."),
        "experiment-india-sms": ("Country / Feature", "India SMS Program or Country-Specific Messaging Charge", "India-associated messaging usage or pricing component.", "Review India destinations, sender, template, segments, and price."),
        "sms-pumping-protection": ("Fraud Protection", "SMS Pumping Fraud Detection and Protection", "Charge for screening messaging traffic for unusual patterns associated with SMS pumping.", "Secondary cost impact. Increase does not by itself prove fraud; correlate with destination and OTP patterns."),
        "phonenumbers-local": ("Number Rental", "Local Twilio Number Rental Charges", "Recurring rental charge for active local Twilio numbers.", "Check whether numbers were added or became billable."),
        "phonenumbers": ("Number Cost Roll-up", "Total Twilio Phone Number Charges", "Consolidated charge across owned number types.", "Can overlap with number-type detail rows."),
        "bundle-sms-bucket": ("Pricing Bundle", "SMS Usage Applied to the US SMS Pricing Bundle", "SMS processed under a configured US pricing bundle or bucket.", "Pricing view that can overlap with base SMS categories."),
        "sms-messages-carrierfees": ("Carrier Fees", "Mobile Carrier Pass-Through Fees for SMS", "Destination carrier fees in addition to base messaging charges.", "Compare countries, networks, and segment growth."),
        "amazon-polly": ("Add-on Service", "Text-to-Speech Processing Through Amazon Polly", "Charge for converting text to speech.", "Not an SMS delivery charge."),
        "failed-message-processing-fee": ("Failure Fee", "Processing Fees for Failed or Undelivered Messages", "Processing charges associated with unsuccessful message attempts.", "Review error codes, destinations, senders, and patterns."),
        "totalprice": ("Authoritative Total", "Final Twilio Bill for the Day", "Authoritative daily billing value returned by Twilio.", "Use for threshold monitoring and financial reporting."),
    }
    group, description, interpretation, relevance = mapping.get(
        raw,
        ("Other Twilio Usage", fallback, "Twilio category without a configured executive description.", "Review raw category, usage unit, and detailed logs."),
    )
    return {"billing_group": group, "executive_description": description, "interpretation": interpretation, "rca_relevance": relevance}


def create_client(user: str, secret: str, account_sid: str | None = None) -> Client:
    http = TwilioHttpClient(
        timeout=int(os.getenv("TWILIO_HTTP_TIMEOUT", "60")),
        max_retries=int(os.getenv("TWILIO_HTTP_MAX_RETRIES", "3")),
    )
    http.session.trust_env = True
    ca = os.getenv("TWILIO_CA_BUNDLE", "").strip()
    http.session.verify = ca if ca else True
    return Client(user, secret, account_sid=account_sid, http_client=http) if account_sid else Client(user, secret, http_client=http)


def clients(master_sid: str, token: str, include_subaccounts: bool):
    master = create_client(master_sid, token)
    yield master_sid, "Master", master
    if include_subaccounts:
        for account in master.api.v2010.accounts.stream(status="active", limit=1000):
            if account.sid != master_sid:
                yield account.sid, account.friendly_name or "Subaccount", create_client(master_sid, token, account.sid)


def collect_messages(master_sid: str, token: str, report_date: date, include_subaccounts: bool):
    start = datetime.combine(report_date, datetime.min.time(), tzinfo=timezone.utc)
    end = start + timedelta(days=1)
    senders = defaultdict(lambda: {"messages": 0, "segments": 0, "cost": Decimal(0), "priced": 0, "unpriced": 0, "delivered": 0, "failed": 0, "undelivered": 0})
    patterns = defaultdict(lambda: {"messages": 0, "segments": 0, "cost": Decimal(0), "unpriced": 0, "failed": 0})
    errors = defaultdict(lambda: {"messages": 0, "segments": 0, "cost": Decimal(0), "unpriced": 0})
    details = []
    for account_sid, account_name, client in clients(master_sid, token, include_subaccounts):
        print(f"  {account_name} | {account_sid}")
        for message in client.messages.stream(date_sent_after=start, date_sent_before=end, limit=None):
            sent = message.date_sent or message.date_created
            if not sent:
                continue
            if sent.tzinfo is None:
                sent = sent.replace(tzinfo=timezone.utc)
            sent = sent.astimezone(timezone.utc)
            if not start <= sent < end:
                continue
            direction = str(message.direction or "").lower()
            if not direction.startswith("outbound"):
                continue
            sender = str(getattr(message, "from_", None) or "Unknown")
            recipient = str(getattr(message, "to", None) or "")
            if sender.lower().startswith("whatsapp:") or recipient.lower().startswith("whatsapp:"):
                continue
            segments = max(int(dec(message.num_segments)), 1)
            price = spend(message.price)
            status = str(message.status or "other").lower()
            body = str(getattr(message, "body", None) or "")
            pattern_id, preview = normalize_body(body)
            error_code = str(message.error_code or "")
            error_message = str(message.error_message or "")

            skey = (report_date.isoformat(), account_sid, account_name, sender)
            srow = senders[skey]
            srow["messages"] += 1; srow["segments"] += segments; srow["cost"] += price
            srow["priced"] += int(message.price is not None); srow["unpriced"] += int(message.price is None)
            srow["delivered"] += int(status == "delivered"); srow["failed"] += int(status == "failed"); srow["undelivered"] += int(status == "undelivered")

            pkey = (report_date.isoformat(), account_name, sender, pattern_id, preview)
            prow = patterns[pkey]
            prow["messages"] += 1; prow["segments"] += segments; prow["cost"] += price
            prow["unpriced"] += int(message.price is None); prow["failed"] += int(status in {"failed", "undelivered"})

            if error_code or status in {"failed", "undelivered"}:
                ekey = (report_date.isoformat(), account_name, sender, error_code or "NO_CODE", error_message or status)
                erow = errors[ekey]
                erow["messages"] += 1; erow["segments"] += segments; erow["cost"] += price; erow["unpriced"] += int(message.price is None)

            details.append({
                "date_utc": report_date.isoformat(), "account_sid": account_sid, "account_name": account_name,
                "from_number": sender, "to_number": recipient, "message_sid": str(message.sid or ""),
                "status": status, "direction": direction, "segments": segments,
                "segment_type": "Single-segment" if segments == 1 else "Multi-segment",
                "message_price": price, "price_available": "No" if message.price is None else "Yes",
                "currency": str(message.price_unit or "").upper(),
                "price_per_segment": price / segments if message.price is not None else Decimal(0),
                "body_length": len(body), "pattern_id": pattern_id, "description_pattern": preview,
                "message_body": body, "date_sent_utc": sent.isoformat(),
                "messaging_service_sid": str(message.messaging_service_sid or ""),
                "error_code": error_code, "error_message": error_message,
            })
    sender_rows = [{"date_utc": k[0], "account_sid": k[1], "account_name": k[2], "from_number": k[3], **number_meta(k[3]), **v} for k, v in senders.items()]
    pattern_rows = [{"date_utc": k[0], "account_name": k[1], "from_number": k[2], "pattern_id": k[3], "description_pattern": k[4], **v} for k, v in patterns.items()]
    error_rows = [{"date_utc": k[0], "account_name": k[1], "from_number": k[2], "error_code": k[3], "error_description": k[4], **v} for k, v in errors.items()]
    return sender_rows, pattern_rows, error_rows, details


def collect_usage(client: Client, report_date: date, include_subaccounts: bool):
    rows = []
    for record in client.usage.records.list(start_date=report_date, end_date=report_date, include_subaccounts=include_subaccounts, limit=1000):
        billing = spend(record.price)
        if billing == 0 and dec(record.count) == 0 and dec(record.usage) == 0:
            continue
        raw = str(record.category or "")
        api_description = str(record.description or "")
        info = category_info(raw, api_description)
        rows.append({
            "date_utc": report_date.isoformat(), "billing_group": info["billing_group"], "raw_category": raw,
            "api_description": api_description, "executive_description": info["executive_description"],
            "billing_interpretation": info["interpretation"], "rca_relevance": info["rca_relevance"],
            "count": str(record.count or "0"), "count_unit": str(record.count_unit or ""),
            "usage": str(record.usage or "0"), "usage_unit": str(record.usage_unit or ""),
            "billing": billing, "currency": str(record.price_unit or "").upper(), "as_of_utc": str(record.as_of or ""),
        })
    return sorted(rows, key=lambda row: row["billing"], reverse=True)


def total_price(usage_rows):
    row = next((x for x in usage_rows if x["raw_category"].lower() == "totalprice"), None)
    return (row["billing"], row["currency"] or "USD") if row else (Decimal(0), "USD")


def daily_summary(report_date, sender_rows, usage_rows):
    total, currency = total_price(usage_rows)
    return {"date_utc": report_date.isoformat(), "active_senders": len(sender_rows),
            "messages": sum(x["messages"] for x in sender_rows), "segments": sum(x["segments"] for x in sender_rows),
            "message_cost": sum((x["cost"] for x in sender_rows), Decimal(0)), "unpriced": sum(x["unpriced"] for x in sender_rows),
            "totalprice": total, "currency": currency}


def compare(daily_rows, sender_rows, pattern_rows, usage_rows, error_rows):
    sb, pb, ub, eb = defaultdict(dict), defaultdict(dict), defaultdict(dict), defaultdict(list)
    for x in sender_rows: sb[x["date_utc"]][(x["account_name"], x["from_number"])] = x
    for x in pattern_rows: pb[x["date_utc"]][(x["account_name"], x["from_number"], x["pattern_id"], x["description_pattern"])] = x
    for x in usage_rows:
        if x["raw_category"].lower() != "totalprice": ub[x["date_utc"]][(x["raw_category"], x["api_description"])] = x
    for x in error_rows: eb[x["date_utc"]].append(x)
    result = {}
    for index, day in enumerate(daily_rows):
        dt = day["date_utc"]; prev = daily_rows[index - 1]["date_utc"] if index else None
        sender_delta, pattern_delta, category_delta = [], [], []
        if prev:
            for key in set(sb[dt]) | set(sb[prev]):
                a, b = sb[dt].get(key, {}), sb[prev].get(key, {})
                sender_delta.append({"account_name": key[0], "from_number": key[1], "messages": a.get("messages", 0), "previous_messages": b.get("messages", 0), "sms_diff": a.get("messages", 0)-b.get("messages", 0), "segments": a.get("segments", 0), "segment_diff": a.get("segments", 0)-b.get("segments", 0), "cost": a.get("cost", Decimal(0)), "cost_diff": a.get("cost", Decimal(0))-b.get("cost", Decimal(0)), "unpriced": a.get("unpriced", 0), "failed": a.get("failed", 0)+a.get("undelivered", 0)})
            for key in set(pb[dt]) | set(pb[prev]):
                a, b = pb[dt].get(key, {}), pb[prev].get(key, {})
                pattern_delta.append({"account_name": key[0], "from_number": key[1], "pattern_id": key[2], "description_pattern": key[3], "messages": a.get("messages", 0), "previous_messages": b.get("messages", 0), "sms_diff": a.get("messages", 0)-b.get("messages", 0), "segments": a.get("segments", 0), "segment_diff": a.get("segments", 0)-b.get("segments", 0), "cost": a.get("cost", Decimal(0)), "cost_diff": a.get("cost", Decimal(0))-b.get("cost", Decimal(0)), "unpriced": a.get("unpriced", 0), "failed": a.get("failed", 0)})
            for key in set(ub[dt]) | set(ub[prev]):
                a, b = ub[dt].get(key, {}), ub[prev].get(key, {})
                info = category_info(key[0], key[1])
                category_delta.append({"billing_group": info["billing_group"], "raw_category": key[0], "executive_description": info["executive_description"], "interpretation": info["interpretation"], "rca_relevance": info["rca_relevance"], "billing": a.get("billing", Decimal(0)), "previous_billing": b.get("billing", Decimal(0)), "billing_diff": a.get("billing", Decimal(0))-b.get("billing", Decimal(0)), "count": a.get("count", "0"), "usage": a.get("usage", "0"), "usage_unit": a.get("usage_unit", "")})
        sender_delta.sort(key=lambda x:(x["sms_diff"],x["cost_diff"]), reverse=True)
        pattern_delta.sort(key=lambda x:(x["sms_diff"],x["cost_diff"]), reverse=True)
        category_delta.sort(key=lambda x:x["billing_diff"], reverse=True)
        result[dt] = {"previous": prev, "senders": sender_delta, "patterns": pattern_delta, "categories": category_delta, "errors": sorted(eb[dt], key=lambda x:x["messages"], reverse=True)}
    return result


def build_app_env_spikes(daily_rows, sender_rows):
    grouped=defaultdict(lambda:{"messages":0,"segments":0,"cost":Decimal(0),"numbers":set()})
    for r in sender_rows:
        key=(r["date_utc"],r["app"],r["environment"],r["country"]); g=grouped[key]
        g["messages"]+=r["messages"]; g["segments"]+=r["segments"]; g["cost"]+=r["cost"]; g["numbers"].add(r["from_number"])
    rows=[]
    for i,day in enumerate(daily_rows):
        if not i: continue
        dt=day["date_utc"]; prev=daily_rows[i-1]["date_utc"]
        keys={k[1:] for k in grouped if k[0] in {dt,prev}}
        for app,env,country in keys:
            a=grouped.get((dt,app,env,country),{}); b=grouped.get((prev,app,env,country),{})
            rows.append({"date_utc":dt,"comparison_date_utc":prev,"app":app,"environment":env,"country":country,
              "phone_numbers":", ".join(sorted(a.get("numbers",set())|b.get("numbers",set()))),
              "messages":a.get("messages",0),"previous_messages":b.get("messages",0),"message_diff":a.get("messages",0)-b.get("messages",0),
              "segments":a.get("segments",0),"previous_segments":b.get("segments",0),"segment_diff":a.get("segments",0)-b.get("segments",0),
              "message_cost":a.get("cost",Decimal(0)),"previous_message_cost":b.get("cost",Decimal(0)),"cost_diff":a.get("cost",Decimal(0))-b.get("cost",Decimal(0))})
    return sorted(rows,key=lambda x:(x["date_utc"],x["segment_diff"],x["message_diff"]),reverse=True)

def executive_bullets(latest, previous, rca, threshold):
    breach = latest["totalprice"] - threshold
    day_change = latest["totalprice"] - previous["totalprice"] if previous else Decimal(0)
    top_sender = next((x for x in rca["senders"] if x["sms_diff"] > 0), None)
    top_pattern = next((x for x in rca["patterns"] if x["sms_diff"] > 0), None)
    pumping = next((x for x in rca["categories"] if x["raw_category"].lower() == "sms-pumping-protection"), None)
    outbound = next((x for x in rca["categories"] if x["raw_category"].lower() == "sms-outbound"), None)
    bullets = [f"The Twilio bill was ${latest['totalprice']:,.2f}, which was ${breach:,.2f} {'above' if breach > 0 else 'below'} the ${threshold:,.2f} daily threshold."]
    if previous: bullets.append(f"Compared with {previous['date_utc']}, the bill changed by ${day_change:+,.2f}; SMS volume changed by {latest['sms_diff']:+,} and billable segments by {latest['segment_diff']:+,}.")
    if outbound: bullets.append(f"Outbound SMS was the primary billing driver, increasing by ${outbound['billing_diff']:+,.2f} to ${outbound['billing']:,.2f}.")
    if top_sender: bullets.append(f"The largest sender-volume contributor was {top_sender['from_number']} ({top_sender['account_name']}), with {top_sender['sms_diff']:+,} additional SMS and {top_sender['segment_diff']:+,} additional segments.")
    if top_pattern: bullets.append(f"The most increased message pattern was '{top_pattern['description_pattern']}', contributing {top_pattern['sms_diff']:+,} SMS and {top_pattern['segment_diff']:+,} segments.")
    if pumping:
        bullets.append(f"SMS Pumping Protection changed by ${pumping['billing_diff']:+,.2f} to ${pumping['billing']:,.2f}. This is a secondary protection-service impact from screened SMS traffic and does not, by itself, prove fraud.")
    if latest["unpriced"]: bullets.append(f"{latest['unpriced']:,} messages were still unpriced, so sender-level cost attribution remains provisional; totalprice is the authoritative bill.")
    return bullets



def build_segment_monitoring(daily_rows, sender_rows, pattern_rows, details):
    """Create operational segment KPIs and threshold results for each date."""
    sender_by_date = defaultdict(list)
    pattern_by_date = defaultdict(list)
    detail_by_date = defaultdict(list)
    for row in sender_rows: sender_by_date[row["date_utc"]].append(row)
    for row in pattern_rows: pattern_by_date[row["date_utc"]].append(row)
    for row in details: detail_by_date[row["date_utc"]].append(row)
    segment_limit = int(os.getenv("TWILIO_DAILY_SEGMENT_THRESHOLD", "15000"))
    avg_limit = dec(os.getenv("TWILIO_AVG_SEGMENTS_THRESHOLD", "2.0"))
    multisegment_limit = dec(os.getenv("TWILIO_MULTI_SEGMENT_PERCENT_THRESHOLD", "20"))
    unpriced_limit = dec(os.getenv("TWILIO_UNPRICED_PERCENT_THRESHOLD", "5"))
    growth_limit = dec(os.getenv("TWILIO_SEGMENT_GROWTH_PERCENT_THRESHOLD", "15"))
    rows = []
    for index, day in enumerate(daily_rows):
        dt = day["date_utc"]
        previous = daily_rows[index - 1] if index else None
        records = detail_by_date[dt]
        multi = sum(1 for row in records if int(row.get("segments", 0)) > 1)
        avg_segments = dec(day["segments"]) / dec(day["messages"]) if day["messages"] else Decimal(0)
        multi_pct = dec(multi) / dec(day["messages"]) * 100 if day["messages"] else Decimal(0)
        unpriced_pct = dec(day["unpriced"]) / dec(day["messages"]) * 100 if day["messages"] else Decimal(0)
        growth_pct = ((dec(day["segments"]) - dec(previous["segments"])) / dec(previous["segments"]) * 100) if previous and previous["segments"] else Decimal(0)
        top_sender = max(sender_by_date[dt], key=lambda x: x["segments"], default={})
        top_pattern = max(pattern_by_date[dt], key=lambda x: x["segments"], default={})
        alerts = []
        if day["segments"] >= segment_limit: alerts.append("Daily segment threshold breached")
        if avg_segments >= avg_limit: alerts.append("High average segments per message")
        if multi_pct >= multisegment_limit: alerts.append("High multi-segment message percentage")
        if unpriced_pct >= unpriced_limit: alerts.append("High unpriced-message percentage")
        if previous and growth_pct >= growth_limit: alerts.append("Abnormal day-over-day segment growth")
        rows.append({
            "date_utc": dt, "messages": day["messages"], "segments": day["segments"],
            "segment_diff": day.get("segment_diff", 0), "segment_growth_pct": growth_pct,
            "average_segments_per_message": avg_segments, "multi_segment_messages": multi,
            "multi_segment_pct": multi_pct, "unpriced_messages": day["unpriced"],
            "unpriced_pct": unpriced_pct, "top_segment_sender": top_sender.get("from_number", ""),
            "top_sender_segments": top_sender.get("segments", 0),
            "top_segment_pattern": top_pattern.get("description_pattern", ""),
            "top_pattern_segments": top_pattern.get("segments", 0),
            "monitor_status": "ALERT" if alerts else "NORMAL", "alert_reasons": "; ".join(alerts) or "None",
        })
    return rows


def destination_group(number):
    value = re.sub(r"[^0-9+]", "", str(number or ""))
    if value.startswith("+"):
        return value[:4] + "*"
    return (value[:3] + "*") if value else "unknown"


def build_pumping_risk_analysis(details, daily_rows, usage_rows):
    """Detect local risk indicators; this does not reproduce Twilio's proprietary model."""
    detail_by_date = defaultdict(list)
    usage_by_date = defaultdict(list)
    for row in details: detail_by_date[row["date_utc"]].append(row)
    for row in usage_rows: usage_by_date[row["date_utc"]].append(row)
    otp_terms = ("security code", "verification code", "verify phone", "otp", "one-time", "reset password")
    rows = []
    for index, day in enumerate(daily_rows):
        dt = day["date_utc"]; records = detail_by_date[dt]
        previous = daily_rows[index - 1] if index else None
        destinations = defaultdict(int); recipients = defaultdict(int); minutes = defaultdict(int)
        otp = 0; failed = 0
        for row in records:
            destinations[destination_group(row.get("to_number"))] += 1
            recipients[str(row.get("to_number", ""))] += 1
            body = str(row.get("message_body", "")).lower()
            otp += int(any(term in body for term in otp_terms))
            failed += int(str(row.get("status", "")).lower() in {"failed", "undelivered"})
            timestamp = str(row.get("date_sent_utc", ""))[:16]
            if timestamp: minutes[timestamp] += 1
        total = len(records)
        top_geo, top_geo_count = max(destinations.items(), key=lambda item: item[1], default=("", 0))
        repeated_recipient = max(recipients.values(), default=0)
        peak_per_minute = max(minutes.values(), default=0)
        volume_growth = ((dec(total) - dec(previous["messages"])) / dec(previous["messages"]) * 100) if previous and previous["messages"] else Decimal(0)
        concentration = dec(top_geo_count) / dec(total) * 100 if total else Decimal(0)
        otp_pct = dec(otp) / dec(total) * 100 if total else Decimal(0)
        failure_pct = dec(failed) / dec(total) * 100 if total else Decimal(0)
        pumping_category = next((x for x in usage_by_date[dt] if x["raw_category"].lower() == "sms-pumping-protection"), None)
        score = 0; indicators = []
        if volume_growth >= 30: score += 25; indicators.append("SMS volume grew at least 30%")
        elif volume_growth >= 15: score += 15; indicators.append("SMS volume grew at least 15%")
        if concentration >= 50 and total >= 100: score += 25; indicators.append("Traffic concentrated in one destination prefix")
        elif concentration >= 30 and total >= 100: score += 15; indicators.append("Elevated geographic/prefix concentration")
        if otp_pct >= 40 and total >= 100: score += 20; indicators.append("High OTP/verification-message share")
        elif otp_pct >= 20 and total >= 100: score += 10; indicators.append("Elevated OTP/verification-message share")
        if repeated_recipient >= 20: score += 15; indicators.append("Many messages sent to one recipient")
        if peak_per_minute >= 100: score += 15; indicators.append("Very high one-minute burst")
        elif peak_per_minute >= 50: score += 8; indicators.append("High one-minute burst")
        if failure_pct >= 20: score += 10; indicators.append("High failed/undelivered rate")
        risk = "HIGH" if score >= 60 else "MEDIUM" if score >= 30 else "LOW"
        rows.append({
            "date_utc": dt, "local_risk_level": risk, "local_risk_score": min(score, 100),
            "important_note": "Local heuristic only; not Twilio's proprietary decision or proof of fraud",
            "sms_volume_growth_pct": volume_growth, "otp_messages": otp, "otp_pct": otp_pct,
            "top_destination_prefix": top_geo, "top_prefix_messages": top_geo_count,
            "top_prefix_concentration_pct": concentration, "max_messages_to_one_recipient": repeated_recipient,
            "peak_messages_per_minute": peak_per_minute, "failed_or_undelivered": failed,
            "failure_pct": failure_pct,
            "pumping_protection_usage_charge": pumping_category["billing"] if pumping_category else Decimal(0),
            "risk_indicators": "; ".join(indicators) or "No configured local indicators breached",
        })
    return rows


def configure_native_usage_triggers(master_sid, token):
    """Optionally create Twilio daily webhook triggers for cost and segments."""
    if not env_bool("TWILIO_CREATE_USAGE_TRIGGERS", False):
        return []
    callback = os.getenv("TWILIO_USAGE_TRIGGER_CALLBACK_URL", "").strip()
    if not callback:
        print("TWILIO_CREATE_USAGE_TRIGGERS=true but callback URL is missing.", file=sys.stderr)
        return []
    requested = [
        ("Daily total cost threshold", "totalprice", os.getenv("TWILIO_DAILY_THRESHOLD", "160")),
        ("Daily outbound SMS segment threshold", "sms-outbound", os.getenv("TWILIO_DAILY_SEGMENT_THRESHOLD", "15000")),
    ]
    url = f"https://api.twilio.com/2010-04-01/Accounts/{master_sid}/Usage/Triggers.json"
    existing = requests.get(url, auth=(master_sid, token), timeout=60).json().get("usage_triggers", [])
    existing_names = {str(item.get("friendly_name", "")) for item in existing}
    results = []
    for name, category, value in requested:
        if name in existing_names:
            results.append({"friendly_name": name, "usage_category": category, "trigger_value": value, "status": "Already exists"})
            continue
        response = requests.post(url, auth=(master_sid, token), timeout=60, data={
            "FriendlyName": name, "UsageCategory": category, "TriggerValue": value,
            "Recurring": "daily", "CallbackUrl": callback, "CallbackMethod": "POST",
        })
        response.raise_for_status()
        results.append({"friendly_name": name, "usage_category": category, "trigger_value": value, "status": "Created"})
    return results


def create_html(filename, daily_rows, usage_rows, rca, threshold, segment_monitoring, pumping_risk, app_env_spikes):
    latest = daily_rows[-1]; previous = daily_rows[-2] if len(daily_rows)>1 else None; info = rca[latest["date_utc"]]
    bullets = executive_bullets(latest, previous, info, threshold)
    css = """body{margin:0;background:#070b14;color:#e7eef8;font-family:Inter,'Segoe UI',Arial,sans-serif}.wrap{max-width:1550px;margin:auto;padding:28px}.hero,.section,.card{background:#101827;border:1px solid #29384e;border-radius:15px;box-shadow:0 10px 28px #0007}.hero{padding:28px;background:linear-gradient(135deg,#142138,#0a3b4b)}h1{margin:0}h2,h3{color:#67e8f9}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px;margin:18px 0}.card{padding:17px}.label,.muted{color:#94a3b8}.value{font-size:25px;font-weight:750;margin-top:6px}.bad,.positive{color:#fb7185;font-weight:700}.warn{color:#fbbf24}.section{padding:20px;margin:18px 0}.boss{background:#172033;border-left:5px solid #67e8f9;padding:15px 22px;line-height:1.7}.table{overflow:auto}table{border-collapse:collapse;width:100%;font-size:13px}th{background:#17233a;color:#67e8f9;text-align:left;padding:10px;position:sticky;top:0}td{padding:9px;border-bottom:1px solid #29384e;vertical-align:top}.pill{background:#164e63;color:#a5f3fc;padding:3px 8px;border-radius:999px}.note{background:#211b0c;border-left:5px solid #fbbf24;padding:15px;line-height:1.65}.wide{min-width:280px}tr:hover td{background:#142138}"""
    out=[f"<!doctype html><html><head><meta charset='utf-8'><title>Twilio Executive RCA</title><style>{css}</style></head><body><div class='wrap'><div class='hero'><h1>Twilio Executive SMS Cost RCA</h1><p class='muted'>Threshold: ${threshold:,.2f} per day | Latest UTC date: {latest['date_utc']}</p></div>"]
    out.append("<div class='cards'>")
    for label,value,cls in [("Latest bill",f"${latest['totalprice']:,.2f}","bad" if latest['totalprice']>threshold else ""),("Threshold variance",f"${latest['totalprice']-threshold:+,.2f}","bad"),("Messages",f"{latest['messages']:,}",""),("SMS difference",f"{latest['sms_diff']:+,}","bad"),("Segments",f"{latest['segments']:,}",""),("Segment difference",f"{latest['segment_diff']:+,}","bad"),("Unpriced",f"{latest['unpriced']:,}","warn")]: out.append(f"<div class='card'><div class='label'>{label}</div><div class='value {cls}'>{value}</div></div>")
    out.append("</div><div class='section'><h2>Boss-Ready Root Cause</h2><ul class='boss'>"+"".join(f"<li>{html.escape(x)}</li>" for x in bullets)+"</ul></div>")
    out.append("<div class='section'><h2>Daily Summary</h2><div class='table'><table><tr><th>Date UTC</th><th>Messages</th><th>SMS Diff</th><th>Segments</th><th>Segment Diff</th><th>Message Cost</th><th>Unpriced</th><th>Total Bill</th><th>Bill Diff</th></tr>")
    for x in daily_rows: out.append(f"<tr><td>{x['date_utc']}</td><td>{x['messages']:,}</td><td>{x['sms_diff']:+,}</td><td>{x['segments']:,}</td><td>{x['segment_diff']:+,}</td><td>${x['message_cost']:,.5f}</td><td class='warn'>{x['unpriced']:,}</td><td>${x['totalprice']:,.5f}</td><td>{x['bill_diff']:+,.5f}</td></tr>")
    out.append("</table></div></div>")
    out.append("<div class='section'><h2>App / Environment Spike Summary</h2><div class='note'>Shows which mapped application, environment, and sender number caused the day-over-day increase.</div><div class='table'><table><tr><th>Date</th><th>Compared With</th><th>App</th><th>Environment</th><th>Country</th><th>Number(s)</th><th>Messages</th><th>Message Diff</th><th>Segments</th><th>Segment Diff</th><th>Cost Diff</th></tr>")
    for x in app_env_spikes:
        if x["message_diff"] or x["segment_diff"] or x["cost_diff"]:
            out.append(f"<tr><td>{x['date_utc']}</td><td>{x['comparison_date_utc']}</td><td><b>{x['app']}</b></td><td><b>{x['environment']}</b></td><td>{x['country']}</td><td>{x['phone_numbers']}</td><td>{x['messages']:,}</td><td>{x['message_diff']:+,}</td><td>{x['segments']:,}</td><td>{x['segment_diff']:+,}</td><td>{x['cost_diff']:+,.5f}</td></tr>")
    out.append("</table></div></div>")
    # Display detailed RCA tables only for dates that have a previous
    # comparison date. The first selected date remains available in the
    # Daily Summary as the baseline, but no empty date block is rendered.
    for day in daily_rows:
        details = rca[day["date_utc"]]
        if not details["previous"]:
            continue
        out.append(
            f"<div class='section'><h2>Date: {day['date_utc']}</h2>"
        )
        if details["previous"]:
            out.append(f"<h3>Sender RCA vs {details['previous']}</h3><div class='table'><table><tr><th>Account</th><th>Sender</th><th>SMS</th><th>SMS Diff</th><th>Segments</th><th>Segment Diff</th><th>Cost Diff</th><th>Unpriced</th><th>Failed</th></tr>")
            for x in details['senders']:
                if x['sms_diff'] or x['cost_diff'] or x['unpriced']:out.append(f"<tr><td>{html.escape(x['account_name'])}</td><td>{html.escape(x['from_number'])}</td><td>{x['messages']:,}</td><td class='{'positive' if x['sms_diff']>0 else ''}'>{x['sms_diff']:+,}</td><td>{x['segments']:,}</td><td>{x['segment_diff']:+,}</td><td>{x['cost_diff']:+,.5f}</td><td>{x['unpriced']:,}</td><td>{x['failed']:,}</td></tr>")
            out.append("</table></div><h3>Message Description Patterns</h3><div class='table'><table><tr><th>Sender</th><th>Description Pattern</th><th>SMS</th><th>SMS Diff</th><th>Segments</th><th>Segment Diff</th><th>Cost Diff</th><th>Unpriced</th></tr>")
            for x in details['patterns'][:30]:
                if x['sms_diff']>0 or x['cost_diff']>0:out.append(f"<tr><td>{html.escape(x['from_number'])}</td><td class='wide'>{html.escape(x['description_pattern'])}</td><td>{x['messages']:,}</td><td class='positive'>{x['sms_diff']:+,}</td><td>{x['segments']:,}</td><td>{x['segment_diff']:+,}</td><td>{x['cost_diff']:+,.5f}</td><td>{x['unpriced']:,}</td></tr>")
            out.append("</table></div><h3>Management-Friendly Billing Categories</h3><div class='table'><table><tr><th>Group</th><th>Raw Category</th><th>Executive Description</th><th>Meaning</th><th>Current</th><th>Previous</th><th>Difference</th><th>RCA Relevance</th></tr>")
            for x in details['categories']:
                if x['billing'] or x['previous_billing']:out.append(f"<tr><td><span class='pill'>{html.escape(x['billing_group'])}</span></td><td>{html.escape(x['raw_category'])}</td><td><b>{html.escape(x['executive_description'])}</b></td><td class='wide'>{html.escape(x['interpretation'])}</td><td>${x['billing']:,.5f}</td><td>${x['previous_billing']:,.5f}</td><td class='{'positive' if x['billing_diff']>0 else ''}'>{x['billing_diff']:+,.5f}</td><td class='wide'>{html.escape(x['rca_relevance'])}</td></tr>")
            out.append("</table></div>")
            if details['errors']:
                out.append("<h3>Error Patterns</h3><div class='table'><table><tr><th>Sender</th><th>Error Code</th><th>Description</th><th>Messages</th><th>Segments</th><th>Cost</th><th>Unpriced</th></tr>")
                for x in details['errors'][:20]:out.append(f"<tr><td>{html.escape(x['from_number'])}</td><td>{html.escape(x['error_code'])}</td><td>{html.escape(x['error_description'])}</td><td>{x['messages']:,}</td><td>{x['segments']:,}</td><td>${x['cost']:,.5f}</td><td>{x['unpriced']:,}</td></tr>")
                out.append("</table></div>")
        out.append("</div>")
    out.append("<div class='section'><h2>SMS Segment Monitoring</h2><div class='table'><table><tr><th>Date</th><th>Status</th><th>Messages</th><th>Segments</th><th>Growth %</th><th>Avg Segments/SMS</th><th>Multi-Segment %</th><th>Unpriced %</th><th>Top Sender Segments</th><th>Alert Reasons</th></tr>")
    for x in segment_monitoring:
        out.append(f"<tr><td>{x['date_utc']}</td><td class='{'positive' if x['monitor_status']=='ALERT' else ''}'>{x['monitor_status']}</td><td>{x['messages']:,}</td><td>{x['segments']:,}</td><td>{x['segment_growth_pct']:+.2f}%</td><td>{x['average_segments_per_message']:.2f}</td><td>{x['multi_segment_pct']:.2f}%</td><td>{x['unpriced_pct']:.2f}%</td><td>{html.escape(x['top_segment_sender'])}: {x['top_sender_segments']:,}</td><td>{html.escape(x['alert_reasons'])}</td></tr>")
    out.append("</table></div></div><div class='section'><h2>SMS Pumping Protection Risk Indicators</h2><div class='note'>This section shows transparent local indicators only. Twilio's exact fraud model is proprietary, and a protection charge or local risk score is not proof of fraud.</div><div class='table'><table><tr><th>Date</th><th>Local Risk</th><th>Score</th><th>Volume Growth</th><th>OTP Share</th><th>Top Destination Prefix</th><th>Concentration</th><th>Peak/Minute</th><th>Max/Recipient</th><th>Failure %</th><th>Protection Charge</th><th>Indicators</th></tr>")
    for x in pumping_risk:
        out.append(f"<tr><td>{x['date_utc']}</td><td class='{'positive' if x['local_risk_level']=='HIGH' else 'warn' if x['local_risk_level']=='MEDIUM' else ''}'>{x['local_risk_level']}</td><td>{x['local_risk_score']}</td><td>{x['sms_volume_growth_pct']:+.2f}%</td><td>{x['otp_pct']:.2f}%</td><td>{html.escape(x['top_destination_prefix'])}</td><td>{x['top_prefix_concentration_pct']:.2f}%</td><td>{x['peak_messages_per_minute']}</td><td>{x['max_messages_to_one_recipient']}</td><td>{x['failure_pct']:.2f}%</td><td>${x['pumping_protection_usage_charge']:,.5f}</td><td>{html.escape(x['risk_indicators'])}</td></tr>")
    out.append("</table></div></div>")
    out.append("<div class='section'><h2>Definitions</h2><div class='note'><b>SMS segment:</b> One logical message can contain multiple billable segments. Long or Unicode messages can therefore cost more than short messages.<br><br><b>Unpriced SMS:</b> The message-level price was null when fetched. This does not mean free. Use totalprice as the authoritative daily bill.<br><br><b>SMS Pumping Protection:</b> Screens traffic for suspicious SMS-pumping behavior. A higher charge indicates increased protected/screened activity, but does not by itself prove fraud.<br><br><b>Category overlap:</b> channels, sms, sms-outbound, and sms-outbound-longcode can overlap. Never add them together.</div></div></div></body></html>")
    Path(filename).write_text("".join(out), encoding="utf-8")


def write_csv(path, rows):
    if not rows:return
    with open(path,"w",newline="",encoding="utf-8-sig") as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows([{k:str(v) if isinstance(v,Decimal) else v for k,v in r.items()} for r in rows])


def excel(path, daily, senders, patterns, errors, usage, details, rca, segment_monitoring, pumping_risk, app_env_spikes, native_triggers):
    wb=Workbook();wb.remove(wb.active)
    def add(name,rows):
        ws=wb.create_sheet(name);ws.sheet_view.showGridLines=False
        if not rows:ws['A1']='No data';return
        headers=list(rows[0]);ws.append(headers)
        for r in rows:ws.append([float(r[h]) if isinstance(r.get(h),Decimal) else r.get(h) for h in headers])
        for c in ws[1]:c.fill=PatternFill('solid',fgColor='12233F');c.font=Font(color='FFFFFF',bold=True);c.alignment=Alignment(wrap_text=True)
        ws.freeze_panes='A2';ws.auto_filter.ref=ws.dimensions
        for i in range(1,ws.max_column+1):ws.column_dimensions[get_column_letter(i)].width=min(max(12,max(len(str(ws.cell(r,i).value or '')) for r in range(1,min(ws.max_row,250)+1))+2),60)
        for row in ws.iter_rows(min_row=2):
            for c in row:c.alignment=Alignment(vertical='top',wrap_text=name in {'SMS Detail Logs','Message Patterns','Billing Categories','Category RCA','Error Analysis'})
    add('Executive Summary',daily);add('App Env Spike Summary',app_env_spikes)
    add('Sender RCA',[dict(date_utc=d,**x) for d,v in rca.items() for x in v['senders']])
    add('Message Pattern RCA',[dict(date_utc=d,**x) for d,v in rca.items() for x in v['patterns']])
    add('Message Patterns',patterns);add('Category RCA',[dict(date_utc=d,**x) for d,v in rca.items() for x in v['categories']]);add('Billing Categories',usage);add('Segment Monitoring',segment_monitoring);add('Pumping Risk Indicators',pumping_risk);add('Native Usage Triggers',native_triggers);add('Error Analysis',errors);add('SMS Detail Logs',details);add('Sender Daily',senders)
    wb.save(path)


def main():
    sid=os.getenv('TWILIO_ACCOUNT_SID','').strip();token=os.getenv('TWILIO_AUTH_TOKEN','').strip()
    if not sid or not token:print('Set TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN in .env',file=sys.stderr);return 2
    yesterday=datetime.now(timezone.utc).date()-timedelta(days=1);start=read_date('From Date UTC',yesterday-timedelta(days=1));end=read_date('To Date UTC',yesterday)
    if start>end or (end-start).days+1>31:print('Use a valid range of 1 to 31 days.',file=sys.stderr);return 2
    threshold=dec(os.getenv('TWILIO_DAILY_THRESHOLD','160'));include=env_bool('TWILIO_INCLUDE_SUBACCOUNTS',True);master=create_client(sid,token)
    daily=[];senders=[];patterns=[];errors=[];details=[];usage=[]
    try:
        for day in date_range(start,end):
            print(f'Collecting {day} UTC...');s,p,e,d=collect_messages(sid,token,day,include);u=collect_usage(master,day,include)
            daily.append(daily_summary(day,s,u));senders+=s;patterns+=p;errors+=e;details+=d;usage+=u
    except (TwilioRestException,requests.RequestException) as exc:print(f'Twilio/network error: {exc}',file=sys.stderr);return 1
    for i,row in enumerate(daily):
        previous=daily[i-1] if i else None
        row.update({'sms_diff':row['messages']-previous['messages'] if previous else 0,'sms_pct':pct(row['messages'],previous['messages']) if previous else '-','segment_diff':row['segments']-previous['segments'] if previous else 0,'segment_pct':pct(row['segments'],previous['segments']) if previous else '-','bill_diff':row['totalprice']-previous['totalprice'] if previous else Decimal(0),'bill_pct':pct(row['totalprice'],previous['totalprice']) if previous else '-'})
    rca=compare(daily,senders,patterns,usage,errors)
    segment_monitoring=build_segment_monitoring(daily,senders,patterns,details)
    pumping_risk=build_pumping_risk_analysis(details,daily,usage)
    app_env_spikes=build_app_env_spikes(daily,senders)
    native_triggers=configure_native_usage_triggers(sid,token)
    prefix=f'twilio_{start}_to_{end}'
    create_html(f'{prefix}_executive_dark_rca.html',daily,usage,rca,threshold,segment_monitoring,pumping_risk,app_env_spikes)
    excel(f'{prefix}_full_sms_rca.xlsx',daily,senders,patterns,errors,usage,details,rca,segment_monitoring,pumping_risk,app_env_spikes,native_triggers)
    write_csv(f'{prefix}_segment_monitoring.csv',segment_monitoring)
    write_csv(f'{prefix}_pumping_risk_indicators.csv',pumping_risk)
    write_csv(f'{prefix}_app_env_spike_summary.csv',app_env_spikes)
    if native_triggers: write_csv(f'{prefix}_native_usage_triggers.csv',native_triggers)
    for name,rows in [('daily_summary',daily),('sender_summary',senders),('message_patterns',patterns),('error_analysis',errors),('billing_categories',usage),('message_details',details)]:write_csv(f'{prefix}_{name}.csv',rows)
    print('\nCreated:',os.path.abspath(f'{prefix}_executive_dark_rca.html'));print('Created:',os.path.abspath(f'{prefix}_full_sms_rca.xlsx'));return 0


if __name__=='__main__':
    raise SystemExit(main())
