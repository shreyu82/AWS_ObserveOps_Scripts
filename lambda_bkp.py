import os
import json
import csv
import base64
import re
from datetime import datetime, timezone, timedelta
from urllib.parse import parse_qs

import boto3
from botocore.exceptions import ClientError
import requests
from requests.auth import HTTPBasicAuth

# ==================================================
# CONFIGURATION
# ==================================================

JIRA_URL = os.environ["JIRA_URL"].rstrip("/")
JIRA_USER = os.environ["JIRA_USER"]
JIRA_TOKEN = os.environ["JIRA_API_TOKEN"]
PROJECT_KEY = os.environ["PROJECT_KEY"]

DEDUP_TABLE_NAME = os.environ.get("DEDUP_TABLE_NAME", "datadog-alert-dedup")
DEDUP_THRESHOLD = int(os.environ.get("DEDUP_THRESHOLD", "3"))
DEDUP_WINDOW_MINUTES = int(os.environ.get("DEDUP_WINDOW_MINUTES", "15"))
DEDUP_WINDOW_SECONDS = DEDUP_WINDOW_MINUTES * 60
DEDUP_TTL_MINUTES = int(os.environ.get("DEDUP_TTL_MINUTES", str(DEDUP_WINDOW_MINUTES * 2)))

# V99: suppress only immediate transport retries. A Datadog trigger/re-notification
# arriving several seconds later must count toward the 3-trigger threshold.
# This intentionally does not use the old 10-second DEDUP_DEBOUNCE_SECONDS value.
DEDUP_RETRY_SUPPRESSION_SECONDS = int(
    os.environ.get("DEDUP_RETRY_SUPPRESSION_SECONDS", "2")
)
DEDUP_DEBOUNCE_SECONDS = DEDUP_RETRY_SUPPRESSION_SECONDS  # backward code compatibility
DEDUP_EVENTID_HISTORY = int(os.environ.get("DEDUP_EVENTID_HISTORY", "20"))

IMMEDIATE_MONITORS_FILE = os.environ.get("IMMEDIATE_MONITORS_FILE", "Monitors_name.txt")
IMMEDIATE_MONITORS_ENV = os.environ.get("IMMEDIATE_MONITORS", "")

# V86/V87: prefixes support/L2/L3 may prepend to a Jira summary after
# renaming or cloning, separated by '|' or '-'. Examples:
#   'L3 | ...', 'L3 - ...', 'SS | ...', 'SEV1 | ...', 'SEV1 -2 ...', 'P1 - ...'
# These are stripped before comparing a ticket summary to
# monitor_name/event_title. NOTE: the primary matcher also uses endswith(),
# which already tolerates ANY prefix; this list is a secondary guard.
SUMMARY_PREFIXES = [
    p.strip().lower() for p in os.environ.get(
        "JIRA_SUMMARY_PREFIXES",
        "l1,l2,l3,sev1,sev2,sev3,ss,p1,p2,p3,escalated,resolved,monitoring,reopened,wip,ack,acknowledged"
    ).split(",") if p.strip()
]

CLOSED_STATUSES = set(s.strip().lower() for s in os.environ.get(
    "JIRA_CLOSED_STATUSES",
    "done,closed,resolved,cancelled,canceled,rejected,won't do,wont do"
).split(","))

OPEN_STATUSES_JQL = os.environ.get(
    "JIRA_OPEN_STATUSES_JQL",
    '"Open","In Progress","Waiting","To Do","Pending","Reopened"'
)

AUTH = HTTPBasicAuth(JIRA_USER, JIRA_TOKEN)
HEADERS = {"Accept": "application/json", "Content-Type": "application/json"}

_dynamodb = boto3.resource("dynamodb")
_dedup_table = _dynamodb.Table(DEDUP_TABLE_NAME)


# ==================================================
# IMMEDIATE MONITOR LIST LOADER (once per container)
# ==================================================

def _load_immediate_monitors():
    names = set()
    for n in IMMEDIATE_MONITORS_ENV.split(","):
        n = n.strip().lower()
        if n:
            names.add(n)
    try:
        here = os.path.dirname(os.path.abspath(__file__))
        path = os.path.join(here, IMMEDIATE_MONITORS_FILE)
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    names.add(line.lower())
            print(f"=== IMMEDIATE: loaded {len(names)} monitor pattern(s) "
                  f"(file={path}, env={'yes' if IMMEDIATE_MONITORS_ENV else 'no'})")
        else:
            print(f"=== IMMEDIATE: file NOT found at {path}; using env only ({len(names)} pattern(s))")
    except Exception as e:
        print(f"=== IMMEDIATE: WARN could not load file: {e}")

    if names:
        print(f"=== IMMEDIATE: patterns preview: {list(names)[:8]}"
              + (" ..." if len(names) > 8 else ""))
    else:
        print("=== IMMEDIATE: none configured -> all monitors use default threshold")
    return names


_IMMEDIATE_MONITORS = _load_immediate_monitors()


def is_immediate_monitor(alert):
    if not _IMMEDIATE_MONITORS:
        return False, None
    mn = (alert.get("monitor_name") or "").lower()
    et = (alert.get("event_title") or "").lower()
    for pat in _IMMEDIATE_MONITORS:
        if pat and (pat in mn or pat in et):
            return True, pat
    return False, None


# ==================================================
# JIRA CONNECTION TEST
# ==================================================

def test_jira_connection():
    response = requests.get(
        f"{JIRA_URL}/rest/api/3/myself",
        auth=AUTH, headers={"Accept": "application/json"}
    )
    print("=== JIRA TEST STATUS ===", response.status_code)
    response.raise_for_status()


# ==================================================
# HELPERS
# ==================================================

def normalize_template_value(value, default=""):
    if value is None:
        return default
    if not isinstance(value, str):
        return value
    stripped = value.strip()
    if not stripped:
        return default
    if (stripped.startswith("{{") and stripped.endswith("}}")) or ("{{" in stripped and "}}" in stripped):
        return default
    if re.match(r"^\$[A-Z][A-Z0-9_]*$", stripped):
        return default
    return stripped


def extract_tag(tags_str, tag_name):
    if not tags_str:
        return "N/A"
    for tag in tags_str.split(","):
        tag = tag.strip()
        if tag.startswith(f"{tag_name}:"):
            return tag.split(":", 1)[1]
    return "N/A"


def get_first_value(payload, keys, default="N/A"):
    for key in keys:
        raw_value = payload.get(key)
        normalized = normalize_template_value(raw_value, None)
        if normalized not in (None, ""):
            return normalized
    return default


def epoch_to_utc(epoch_value):
    try:
        if not epoch_value:
            return "N/A"
        epoch_value = str(epoch_value).strip()
        if epoch_value.isdigit():
            ts = int(epoch_value)
            if len(epoch_value) >= 13:
                ts = ts / 1000
            dt = datetime.fromtimestamp(ts, tz=timezone.utc)
            return dt.strftime("%Y-%m-%d %H:%M:%S (UTC timezone)")
    except Exception as e:
        print(f"Epoch conversion failed: {e}")
    return epoch_value


def extract_threshold_from_query(query_str):
    if not query_str:
        return None
    m = re.search(r"([<>]=?|==)\s*([0-9.]+)\s*$", query_str.strip())
    if m:
        return m.group(2).rstrip(",.")
    m2 = re.search(r"([<>]=?|==)\s*([0-9.]+)", query_str)
    if m2:
        return m2.group(2).rstrip(",.")
    return None


def extract_metric_values(alert_text):
    current_value = "N/A"
    warning_level = "N/A"
    threshold = "N/A"
    if not alert_text:
        return current_value, warning_level, threshold

    for pat in [
        r"\*{0,2}current\s+value\s*:?\s*\*{0,2}\s*[:=]?\s*([0-9.,]+)",
        r"triggered\s+for\s+the\s+following\s+value\s*[:=]\s*([0-9.,]+)",
        r"value\s+was\s+([0-9.,]+)",
    ]:
        m = re.search(pat, alert_text, re.IGNORECASE)
        if m:
            current_value = m.group(1).strip().rstrip(",.")
            break

    for pat in [
        r"\*{0,2}warning\s+level\s*:?\s*\*{0,2}\s*[:=]?\s*([0-9.,]+)",
        r"\*{0,2}warning\s+threshold\s*:?\s*\*{0,2}\s*[:=]?\s*([0-9.,]+)",
    ]:
        m = re.search(pat, alert_text, re.IGNORECASE)
        if m:
            warning_level = m.group(1).strip().rstrip(",.")
            break

    for pat in [
        r"\*{0,2}threshold\s*:?\s*\*{0,2}\s*[:=]?\s*([0-9.,]+)",
        r"\*{0,2}alert\s+threshold\s*:?\s*\*{0,2}\s*[:=]?\s*([0-9.,]+)",
        r"\*{0,2}critical\s+threshold\s*:?\s*\*{0,2}\s*[:=]?\s*([0-9.,]+)",
    ]:
        m = re.search(pat, alert_text, re.IGNORECASE)
        if m:
            threshold = m.group(1).strip().rstrip(",.")
            break

    return current_value, warning_level, threshold


def clean_event_message(raw):
    if not raw:
        return ""
    text = raw.strip()
    text = re.sub(r"^%%%\s*", "", text)
    text = re.sub(r"\s*%%%$", "", text)
    text = text.replace("&gt;", ">").replace("&lt;", "<").replace("&amp;", "&")
    return text.strip()


# ==================================================
# MARKDOWN -> JIRA ADF CONVERTER
# ==================================================

_INLINE_PATTERN = re.compile(
    r"(?P<imglink>\[!\[(?P<imgalt>[^\]]*)\]\((?P<imgurl>[^)]+)\)\]\((?P<linkurl>[^)]+)\))"
    r"|(?P<link>\[(?P<ltext>[^\]]+)\]\((?P<lurl>[^)]+)\))"
    r"|(?P<image>!\[(?P<ialt>[^\]]*)\]\((?P<iurl>[^)]+)\))"
    r"|(?P<bold>\*\*(?P<btext>[^*]+)\*\*)"
    r"|(?P<code>`(?P<ctext>[^`]+)`)"
    r"|(?P<url>https?://[^\s\)\]\}<>\"']+)"
)


def _make_text_node(text, marks=None):
    node = {"type": "text", "text": text}
    if marks:
        node["marks"] = marks
    return node


def _parse_inline(line):
    nodes = []
    pos = 0
    for m in _INLINE_PATTERN.finditer(line):
        if m.start() > pos:
            plain = line[pos:m.start()]
            if plain:
                nodes.append(_make_text_node(plain))
        if m.group("imglink"):
            # V117: Preserve the Datadog nested Markdown appearance requested in Jira:
            # [![Metric Graph](snapshot-url)](monitor-url)
            # Jira ADF cannot nest one hyperlink inside another, so the snapshot URL and
            # monitor URL are emitted as two adjacent clickable links while preserving
            # the exact visible Markdown-style labels and punctuation.
            image_label = m.group("imgalt") or "Metric Graph"
            nodes.extend([
                _make_text_node(f"[![{image_label}]("),
                _make_text_node(
                    m.group("imgurl"),
                    [{"type": "link", "attrs": {"href": m.group("imgurl")}}]
                ),
                _make_text_node(")]("),
                _make_text_node(
                    m.group("linkurl"),
                    [{"type": "link", "attrs": {"href": m.group("linkurl")}}]
                ),
                _make_text_node(")")
            ])
        elif m.group("link"):
            link_text = m.group("ltext")
            link_url = m.group("lurl")
            # V117: Datadog footer links must remain visibly wrapped as
            # [[Monitor Status](url)], [[Edit Monitor](url)] and [[Related Logs](url)].
            if link_text.strip().lower() in {"monitor status", "edit monitor", "related logs"}:
                nodes.extend([
                    _make_text_node(f"[[{link_text}]("),
                    _make_text_node(
                        link_url,
                        [{"type": "link", "attrs": {"href": link_url}}]
                    ),
                    _make_text_node(")]"),
                ])
            else:
                nodes.append(_make_text_node(
                    link_text,
                    [{"type": "link", "attrs": {"href": link_url}}]
                ))
        elif m.group("image"):
            nodes.append(_make_text_node(
                m.group("ialt") or "Image",
                [{"type": "link", "attrs": {"href": m.group("iurl")}}]
            ))
        elif m.group("bold"):
            nodes.append(_make_text_node(m.group("btext"), [{"type": "strong"}]))
        elif m.group("code"):
            nodes.append(_make_text_node(m.group("ctext"), [{"type": "code"}]))
        elif m.group("url"):
            url = m.group("url")
            trail = ""
            while url and url[-1] in ".,;:!?":
                trail = url[-1] + trail
                url = url[:-1]
            nodes.append(_make_text_node(url, [{"type": "link", "attrs": {"href": url}}]))
            if trail:
                nodes.append(_make_text_node(trail))
        pos = m.end()

    if pos < len(line):
        tail = line[pos:]
        if tail:
            nodes.append(_make_text_node(tail))
    if not nodes:
        nodes.append(_make_text_node(line))
    return nodes


def markdown_to_adf(text):
    if not text:
        return [{"type": "paragraph", "content": [{"type": "text", "text": "N/A"}]}]
    lines = text.split("\n")
    blocks = []
    i = 0
    while i < len(lines):
        line = lines[i].rstrip()
        if not line.strip():
            i += 1
            continue
        if re.match(r"^\s*-\s*-\s*-\s*$", line) or re.match(r"^\s*\*\s*\*\s*\*\s*$", line):
            blocks.append({"type": "rule"})
            i += 1
            continue
        if line.lstrip().startswith("> "):
            quote_paras = []
            while i < len(lines) and lines[i].lstrip().startswith("> "):
                q = lines[i].lstrip()[2:].strip()
                if q:
                    quote_paras.append({"type": "paragraph", "content": _parse_inline(q)})
                i += 1
            if not quote_paras:
                quote_paras = [{"type": "paragraph", "content": [{"type": "text", "text": " "}]}]
            blocks.append({"type": "blockquote", "content": quote_paras})
            continue
        if re.match(r"^\s*-\s+", line):
            items = []
            while i < len(lines) and re.match(r"^\s*-\s+", lines[i]):
                item_text = re.sub(r"^\s*-\s+", "", lines[i]).strip()
                items.append({
                    "type": "listItem",
                    "content": [{"type": "paragraph", "content": _parse_inline(item_text)}]
                })
                i += 1
            blocks.append({"type": "bulletList", "content": items})
            continue
        blocks.append({"type": "paragraph", "content": _parse_inline(line.strip())})
        i += 1
    if not blocks:
        blocks = [{"type": "paragraph", "content": [{"type": "text", "text": text}]}]
    return blocks


# ==================================================
# PARSE ALERT
# ==================================================

def parse_alert(event):
    body = event.get("body", "")
    if event.get("isBase64Encoded", False):
        body = base64.b64decode(body).decode("utf-8")

    print("=== DECODED BODY ===")
    print(body)

    alert_payload = {}
    body_text = body.strip() if isinstance(body, str) else ""
    if body_text.startswith("{") or body_text.startswith("["):
        try:
            parsed_json = json.loads(body_text)
            if isinstance(parsed_json, dict):
                alert_payload = parsed_json
        except json.JSONDecodeError:
            alert_payload = {}
    else:
        parsed_qs = parse_qs(body)
        alert_payload = {k: v[0] for k, v in parsed_qs.items()}

    print("=== RAW ALERT PAYLOAD FROM DATADOG ===")
    print(json.dumps(alert_payload, indent=2))

    tags = normalize_template_value(alert_payload.get("tags"), "")
    environment = extract_tag(tags, "env")

    raw_link = normalize_template_value(alert_payload.get("link"), "")
    link = raw_link
    if raw_link:
        href_match = re.search(r'href="([^"]+)"', raw_link)
        if href_match:
            link = href_match.group(1)
        link = link.replace("&amp;quot;", "").replace('"', "").strip()

    raw_triggered_at = normalize_template_value(alert_payload.get("triggered_at"), "N/A")

    event_message_raw = normalize_template_value(alert_payload.get("event_message"), "")
    event_message_clean = clean_event_message(event_message_raw)

    alert_text_value = normalize_template_value(alert_payload.get("alert_text"), "")
    search_text_for_metrics = event_message_clean or alert_text_value
    extracted_cv, extracted_wl, extracted_th = extract_metric_values(search_text_for_metrics)

    alert_status_raw = normalize_template_value(alert_payload.get("alert_status"), "")
    alert_query_raw = normalize_template_value(alert_payload.get("alert_query"), "")
    query_threshold = (
        extract_threshold_from_query(alert_query_raw)
        or extract_threshold_from_query(alert_status_raw)
    )

    current_value_final = get_first_value(
        alert_payload,
        ["trigger_value", "current_value", "value", "alert_value", "metric_value"],
        extracted_cv
    )

    threshold_final = get_first_value(
        alert_payload,
        ["critical_threshold", "alert_threshold", "threshold"],
        None
    )
    if threshold_final in (None, "N/A"):
        threshold_final = extracted_th if extracted_th and extracted_th != "N/A" else (query_threshold or "N/A")

    warning_level_final = get_first_value(
        alert_payload,
        ["warning_threshold", "warning_level", "warn_threshold"],
        None
    )
    if warning_level_final in (None, "N/A"):
        warning_level_final = extracted_wl if extracted_wl else "N/A"

    parsed_alert = {
        "monitor_id": normalize_template_value(alert_payload.get("monitor_id"), "UNKNOWN"),
        "event_id": normalize_template_value(alert_payload.get("event_id"), ""),
        "monitor_name": normalize_template_value(alert_payload.get("monitor_name"), ""),
        "event_title": normalize_template_value(alert_payload.get("event_title"), ""),
        "event_type": normalize_template_value(alert_payload.get("event_type"), ""),
        "alert_status": alert_status_raw,
        "alert_query": alert_query_raw,
        "priority": normalize_template_value(alert_payload.get("priority"), "N/A"),
        "host": normalize_template_value(alert_payload.get("host"), "unknown"),
        "triggered_at": epoch_to_utc(raw_triggered_at),
        "scope": normalize_template_value(alert_payload.get("scope"), "N/A"),
        "related_graph": normalize_template_value(alert_payload.get("related_graph"), ""),
        "current_value": current_value_final,
        "threshold": threshold_final,
        "warning_level": warning_level_final,
        "environment": environment or "production",
        "alert_text": alert_text_value,
        "event_message": event_message_clean,
        "datadog_message": normalize_template_value(alert_payload.get("datadog_message"), ""),
        "tags": tags,
        "link": link
    }

    print("=== PARSED ALERT ===")
    print(json.dumps(parsed_alert, indent=2))
    return parsed_alert


# ==================================================
# JIRA HELPERS
# ==================================================

def get_issue_status(issue_key):
    if not issue_key:
        return None
    try:
        response = requests.get(
            f"{JIRA_URL}/rest/api/3/issue/{issue_key}?fields=status",
            auth=AUTH,
            headers={"Accept": "application/json"},
            timeout=10
        )
        if response.status_code == 404:
            print(f"=== JIRA STATUS: {issue_key} NOT FOUND (404)")
            return "__not_found__"
        response.raise_for_status()
        data = response.json()
        status_name = (
            data.get("fields", {}).get("status", {}).get("name", "").strip().lower()
        )
        print(f"=== JIRA STATUS: {issue_key} = '{status_name}'")
        return status_name
    except Exception as e:
        print(f"=== JIRA STATUS: error fetching {issue_key}: {e}")
        return None


def is_ticket_open(issue_key):
    status = get_issue_status(issue_key)
    if status is None:
        return None
    if status == "__not_found__":
        return False
    if status in CLOSED_STATUSES:
        return False
    return True


# ==================================================
# DEDUPLICATION LOGIC (DynamoDB)
# ==================================================

def canonical_event_title(value):
    """
    Canonical identity used on BOTH DynamoDB and Jira sides.

    Remove only a leading Datadog manual-test wrapper:
      [TEST], [ Test ], [TEST ], [ TEST ]

    Preserve all remaining event-title content, including host, name, API,
    resource, stage, pod, function, and other dimensions.
    """
    text = str(value or "").strip()
    text = re.sub(
        r"^\s*\[\s*TEST\s*\]\s*",
        "",
        text,
        flags=re.IGNORECASE,
    )
    return re.sub(r"\s+", " ", text).strip()


def canonical_alert_title(value):
    """Compatibility wrapper for older V110 calls."""
    return canonical_event_title(value)


def canonical_jira_title(value):
    """Jira uses exactly the same event-title canonicalization."""
    return canonical_event_title(value)


def build_alert_key(alert):
    """DynamoDB key uses event_title first and removes only leading [TEST]."""
    alert = alert or {}
    title = canonical_event_title(
        alert.get("event_title") or alert.get("monitor_name")
    )
    if not title:
        raise ValueError("Unsafe alert key rejected: event_title is unavailable")
    return f"title::{title}"


def _is_duplicate_delivery(item, alert, now):
    """
    Suppress only an immediate duplicate transport delivery.

    Important V99 behavior:
      * Same event_id after >= DEDUP_RETRY_SUPPRESSION_SECONDS is counted.
      * Same event_id inside the suppression interval is treated as an API/webhook retry.
      * Set DEDUP_RETRY_SUPPRESSION_SECONDS=0 to count every invocation.

    This fixes the observed case where a trigger repeated after 5 seconds was
    incorrectly skipped by the prior 10-second debounce.
    """
    if not item:
        return False, ""

    event_id = str(alert.get("event_id") or "").strip()

    # Backward compatible with:
    #   old value: "8759163520446502224"
    #   new value: "8759163520446502224 | 2026-08-10 15:54:42 IST"
    seen = []
    for value in (item.get("processed_event_ids", []) or []):
        if isinstance(value, dict):
            # Compatibility with the previously generated map format.
            stored_event_id = str(value.get("event_id") or "").strip()
        else:
            stored_event_id = str(value).split(" | ", 1)[0].strip()
        if stored_event_id:
            seen.append(stored_event_id)

    last_ts = item.get("last_alert_ts")

    if last_ts is None:
        return False, ""

    gap = max(0, now - int(last_ts))
    suppression = max(0, DEDUP_RETRY_SUPPRESSION_SECONDS)

    # A value of zero explicitly disables duplicate suppression.
    if suppression == 0:
        print(
            f"=== DEDUP: retry suppression disabled; counting invocation "
            f"event_id={event_id or '(none)'} gap={gap}s ==="
        )
        return False, ""

    if gap < suppression:
        if event_id and event_id in seen:
            return True, (
                f"immediate webhook retry: event_id {event_id} repeated after {gap}s "
                f"(< {suppression}s)"
            )
        if not event_id:
            return True, (
                f"immediate webhook retry without event_id after {gap}s "
                f"(< {suppression}s)"
            )

    if event_id and event_id in seen:
        print(
            f"=== DEDUP: repeated event_id {event_id} after {gap}s "
            f"(>= {suppression}s); COUNTING AS TRIGGER ==="
        )
    else:
        print(
            f"=== DEDUP: new delivery event_id={event_id or '(none)'} "
            f"gap={gap}s; COUNTING AS TRIGGER ==="
        )

    return False, ""


def _format_ist_from_epoch(epoch_seconds):
    """Return a readable ISO-style timestamp in Indian Standard Time."""
    ist = timezone(timedelta(hours=5, minutes=30))
    return datetime.fromtimestamp(int(epoch_seconds), tz=timezone.utc).astimezone(ist).strftime(
        "%Y-%m-%d %H:%M:%S IST"
    )


def _append_event_id(existing, event_id, processed_epoch):
    """Store each event ID and IST time together as one DynamoDB string."""
    event_id = str(event_id or "").strip()
    entries = []

    for value in (existing or []):
        if isinstance(value, dict):
            # Migrate the earlier map structure to a single string.
            stored_event_id = str(value.get("event_id") or "").strip()
            stored_time = str(value.get("processed_at_ist") or "N/A").strip()
            display_value = f"{stored_event_id} | {stored_time}" if stored_event_id else ""
        else:
            display_value = str(value).strip()
            stored_event_id = display_value.split(" | ", 1)[0].strip()

        # Remove an older occurrence of the current ID so its latest time is retained.
        if stored_event_id and stored_event_id != event_id:
            entries.append(display_value)

    if event_id:
        entries.append(f"{event_id} | {_format_ist_from_epoch(processed_epoch)}")

    if len(entries) > DEDUP_EVENTID_HISTORY:
        entries = entries[-DEDUP_EVENTID_HISTORY:]

    return entries


def _persist_counter(alert_key, window_start, counter, ttl, now, event_ids):
    _dedup_table.update_item(
        Key={"alert_key": alert_key},
        UpdateExpression=("SET #ws = :ws, #cnt = :cnt, #exp = :ttl, "
                          "#lat = :now, #pe = :pe"),
        ExpressionAttributeNames={
            "#ws": "window_start", "#cnt": "counter", "#exp": "expires_at",
            "#lat": "last_alert_ts", "#pe": "processed_event_ids",
        },
        ExpressionAttributeValues={
            ":ws": window_start, ":cnt": counter, ":ttl": ttl,
            ":now": now, ":pe": event_ids,
        },
    )


def _reset_counter_clear_ticket(alert_key, window_start, ttl, now, event_ids):
    _dedup_table.update_item(
        Key={"alert_key": alert_key},
        UpdateExpression=("SET #ws = :ws, #cnt = :zero, #tc = :false, #exp = :ttl, "
                          "#lat = :now, #pe = :pe REMOVE #jk"),
        ExpressionAttributeNames={
            "#ws": "window_start", "#cnt": "counter", "#tc": "ticket_created",
            "#exp": "expires_at", "#jk": "jira_key",
            "#lat": "last_alert_ts", "#pe": "processed_event_ids",
        },
        ExpressionAttributeValues={
            ":ws": window_start, ":zero": 0, ":false": False, ":ttl": ttl,
            ":now": now, ":pe": event_ids,
        },
    )


def _reset_counter_keep_ticket(alert_key, window_start, ttl, now, event_ids):
    _dedup_table.update_item(
        Key={"alert_key": alert_key},
        UpdateExpression=("SET #ws = :ws, #cnt = :zero, #exp = :ttl, "
                          "#lat = :now, #pe = :pe"),
        ExpressionAttributeNames={
            "#ws": "window_start", "#cnt": "counter", "#exp": "expires_at",
            "#lat": "last_alert_ts", "#pe": "processed_event_ids",
        },
        ExpressionAttributeValues={
            ":ws": window_start, ":zero": 0, ":ttl": ttl,
            ":now": now, ":pe": event_ids,
        },
    )


def save_alert_metadata(alert):
    """Save readable metadata alongside the stable monitor::<monitor_id> key."""
    alert_key = build_alert_key(alert)
    monitor_id = str(alert.get("monitor_id") or "").strip()
    monitor_name = str(alert.get("monitor_name") or "").strip()
    event_title = str(alert.get("event_title") or "").strip()
    jira_search_title = canonical_alert_title(monitor_name or event_title)
    priority = resolve_monitor_priority(alert)

    try:
        _dedup_table.update_item(
            Key={"alert_key": alert_key},
            UpdateExpression=(
                "SET #mid = :mid, #mn = :mn, #et = :et, "
                "#jst = :jst, #pri = :pri"
            ),
            ExpressionAttributeNames={
                "#mid": "monitor_id",
                "#mn": "monitor_name",
                "#et": "event_title",
                "#jst": "jira_search_title",
                "#pri": "last_payload_priority",
            },
            ExpressionAttributeValues={
                ":mid": monitor_id,
                ":mn": monitor_name,
                ":et": event_title,
                ":jst": jira_search_title,
                ":pri": priority,
            },
        )
        print(json.dumps({
            "DEDUP_METADATA_SAVED": True,
            "alert_key": alert_key,
            "monitor_id": monitor_id,
            "monitor_name": monitor_name,
            "jira_search_title": jira_search_title,
            "priority": priority,
        }, indent=2))
    except ClientError as exc:
        print(f"=== DEDUP METADATA WARNING: {exc} ===")


def check_and_track_alert(alert):
    """
    Duplicate-webhook suppression + SINGLE-counter TUMBLING-window dedup.

    IMMEDIATE monitors -> effective_threshold = 1 (create on first trigger).
    Standard monitors  -> effective_threshold = DEDUP_THRESHOLD (3-in-15).

    When the threshold is reached the handler ALWAYS Jira-searches for the
    LATEST-created matching OPEN ticket (see search_open_issue). The decision
    values below just tell the handler whether we already have prior context:
      - tracked ticket OPEN   -> COMMENT_ON_EXISTING (handler still re-searches)
      - tracked ticket CLOSED -> CREATE_TICKET
      - no tracked ticket     -> CREATE_TICKET
    """
    alert_key = build_alert_key(alert)
    event_id = (alert.get("event_id") or "").strip()
    now = int(datetime.now(tz=timezone.utc).timestamp())
    ttl = now + (DEDUP_TTL_MINUTES * 60)

    immediate, matched_pat = is_immediate_monitor(alert)
    effective_threshold = 1 if immediate else DEDUP_THRESHOLD

    print(f"=== DEDUP: alert_key = {alert_key}")
    print(f"=== DEDUP: now={now}, event_id={event_id or '(none)'}, "
          f"window={DEDUP_WINDOW_MINUTES}min ({DEDUP_WINDOW_SECONDS}s)")
    if immediate:
        print(f"=== DEDUP: IMMEDIATE monitor (matched '{matched_pat}') "
              f"-> effective_threshold=1 (single-trigger)")
    else:
        print(f"=== DEDUP: standard monitor -> effective_threshold={effective_threshold} "
              f"({effective_threshold}-in-{DEDUP_WINDOW_MINUTES}min)")

    try:
        resp = _dedup_table.get_item(Key={"alert_key": alert_key})
        item = resp.get("Item")

        # DynamoDB TTL deletion is asynchronous, so expire logically now.
        if item:
            item_expires_at = int(item.get("expires_at", 0) or 0)
            if item_expires_at and item_expires_at <= now:
                print(
                    f"=== DEDUP: LOGICALLY EXPIRED ITEM -> NEW WINDOW; "
                    f"expires_at={item_expires_at}, now={now} ==="
                )
                try:
                    _dedup_table.delete_item(
                        Key={"alert_key": alert_key},
                        ConditionExpression="#exp <= :now",
                        ExpressionAttributeNames={"#exp": "expires_at"},
                        ExpressionAttributeValues={":now": now},
                    )
                    print("=== DEDUP: expired item explicitly deleted ===")
                except ClientError as delete_error:
                    print(f"=== DEDUP: expired-item delete result: {delete_error} ===")
                item = None

        # ---- Step 0: duplicate-delivery suppression ----
        is_dup, dup_reason = _is_duplicate_delivery(item, alert, now)
        if is_dup:
            print(f"=== DEDUP: DUPLICATE DELIVERY -> {dup_reason} (counter unchanged)")
            try:
                _dedup_table.update_item(
                    Key={"alert_key": alert_key},
                    UpdateExpression="SET #exp = :ttl, #lat = :now",
                    ExpressionAttributeNames={"#exp": "expires_at", "#lat": "last_alert_ts"},
                    ExpressionAttributeValues={":ttl": ttl, ":now": now},
                )
            except ClientError as e:
                print(f"=== DEDUP: WARN could not bump TTL on duplicate: {e}")
            return {"decision": "DUPLICATE", "counter": int((item or {}).get("counter", 0)),
                    "jira_key": (item or {}).get("jira_key"),
                    "reason": dup_reason}

        # ---- Step 1: window / counter resolution ----
        if not item:
            window_start = now
            base_counter = 0
            ticket_created = False
            jira_key = None
            prior_event_ids = []
            print(f"=== DEDUP: NO RECORD -> new window (window_start={now}, base_counter=0)")
        else:
            prev_ws = int(item.get("window_start", now))
            prev_counter = int(item.get("counter", 0))
            ticket_created = bool(item.get("ticket_created", False))
            jira_key = item.get("jira_key")
            prior_event_ids = item.get("processed_event_ids", []) or []
            elapsed = now - prev_ws

            print(f"=== DEDUP: prev_window_start={prev_ws}, prev_counter={prev_counter}, "
                  f"ticket_created={ticket_created}, jira_key={jira_key}")
            print(f"=== DEDUP: elapsed={elapsed}s ({elapsed/60:.2f}min) vs window={DEDUP_WINDOW_SECONDS}s")

            if elapsed >= DEDUP_WINDOW_SECONDS:
                window_start = now
                base_counter = 0
                print(f"=== DEDUP: >>> WINDOW EXPIRED -> RESET window_start={now}, base_counter=0")
            else:
                window_start = prev_ws
                base_counter = prev_counter
                print(f"=== DEDUP: >>> WITHIN WINDOW -> base_counter={base_counter}")

        counter = base_counter + 1
        print(f"=== DEDUP: counter = {base_counter} + 1 = {counter} (threshold={effective_threshold})")

        new_event_ids = _append_event_id(prior_event_ids, event_id, now)

        # ---- Step 2: below threshold -> SKIP ----
        if counter < effective_threshold:
            _persist_counter(alert_key, window_start, counter, ttl, now, new_event_ids)
            return {"decision": "SKIP", "counter": counter, "jira_key": jira_key,
                    "reason": f"Counter {counter}/{effective_threshold} in current {DEDUP_WINDOW_MINUTES}min window"}

        # ---- Step 3: threshold reached ----
        if ticket_created and jira_key:
            open_state = is_ticket_open(jira_key)
            if open_state is True:
                _reset_counter_keep_ticket(alert_key, window_start, ttl, now, new_event_ids)
                return {"decision": "COMMENT_ON_EXISTING", "counter": counter, "jira_key": jira_key,
                        "reason": f"Threshold {effective_threshold} reached; tracked ticket {jira_key} OPEN -> comment (handler re-searches for LATEST)"}
            _reset_counter_clear_ticket(alert_key, window_start, ttl, now, new_event_ids)
            return {"decision": "CREATE_TICKET", "counter": counter, "jira_key": None,
                    "reason": f"Threshold {effective_threshold} reached; tracked ticket {jira_key} CLOSED -> create new"}

        _reset_counter_clear_ticket(alert_key, window_start, ttl, now, new_event_ids)
        tag = "IMMEDIATE single-trigger" if immediate else f"{counter}-in-{DEDUP_WINDOW_MINUTES}min"
        return {"decision": "CREATE_TICKET", "counter": counter, "jira_key": None,
                "reason": f"Threshold {effective_threshold} reached ({tag}); no tracked ticket -> create (after Jira open-check)"}

    except ClientError as e:
        print(f"=== DEDUP: ERROR DynamoDB: {e}")
        print("=== DEDUP: FAIL-SAFE -> CREATE_TICKET")
        return {"decision": "CREATE_TICKET", "counter": -1, "jira_key": None,
                "reason": f"DynamoDB error, safety fallback: {e}"}
    except Exception as e:
        print(f"=== DEDUP: UNEXPECTED ERROR: {e}")
        return {"decision": "CREATE_TICKET", "counter": -1, "jira_key": None,
                "reason": f"Unexpected error, safety fallback: {e}"}


def mark_ticket_created(alert, jira_key):
    alert_key = build_alert_key(alert)
    now = int(datetime.now(tz=timezone.utc).timestamp())
    ttl = now + (DEDUP_TTL_MINUTES * 60)
    try:
        _dedup_table.update_item(
            Key={"alert_key": alert_key},
            UpdateExpression="SET #tc = :true, #jk = :jk, #exp = :ttl, #tca = :now",
            ExpressionAttributeNames={
                "#tc": "ticket_created", "#jk": "jira_key",
                "#exp": "expires_at", "#tca": "ticket_created_at",
            },
            ExpressionAttributeValues={":true": True, ":jk": jira_key, ":ttl": ttl, ":now": now},
        )
        print(f"=== DEDUP: marked ticket_created=True, jira_key={jira_key} for {alert_key}")
    except ClientError as e:
        print(f"=== DEDUP: WARN could not update jira_key: {e}")


# ==================================================
# SEARCH EXISTING OPEN ISSUE IN JIRA (safety net)
#
#   FIX (V85): match ticket summary against BOTH monitor_name and
#   event_title (create_issue uses monitor_name for the summary), using
#   normalized comparison.
#
#   FIX (V86): tolerate tickets RENAMED/CLONED with a prefix such as
#   "L3 | ...". When multiple open tickets match, pick the LATEST created.
#
#   FIX (V87):
#     (a) prefix separator can be '|' OR '-' (e.g. 'L3 | ', 'L3 - ',
#         'SS | ', 'sev1 | ', 'sev1 -2 '). The primary matcher also uses
#         endswith(), which tolerates ANY prefix regardless of separator.
#     (b) the handler now ALWAYS calls this search on every post-threshold
#         decision (including COMMENT_ON_EXISTING) so it always comments on
#         the LATEST-created matching open ticket, never a stale tracked one.
# ==================================================

def _norm(s):
    return canonical_jira_title(s).lower()


def _strip_summary_prefixes(summary):
    """
    Remove one or more leading support prefixes separated by '|' or '-'.
    Examples stripped: 'L3 | ', 'L3 - ', 'SS | ', 'SEV1 | ', 'SEV1 -2 ',
    'P1 - ', and chained prefixes like 'L3 | P1 - '.
    Only tokens whose leading word is listed in SUMMARY_PREFIXES are removed
    (e.g. 'sev1 -2' -> leading word 'sev1' is known), so we never over-strip
    a genuine summary that happens to contain '-' or '|'.
    """
    s = summary or ""
    while True:
        m = re.match(r"^\s*([^|\-]{1,20}?)\s*[|\-]\s*(.*)$", s, flags=re.DOTALL)
        if not m:
            break
        token = m.group(1).strip().lower()
        lead = token.split()[0] if token.split() else token
        if token in SUMMARY_PREFIXES or lead in SUMMARY_PREFIXES:
            s = m.group(2)
            continue
        break
    return s


def _summary_matches(summary, candidates):
    """
    True if a Jira summary matches any candidate (monitor_name / event_title).
    Tolerant of:
      - whitespace / case differences (via _norm)
      - support-added prefixes with '|' or '-' separators (endswith + strip)
    """
    raw_norm = _norm(summary)
    stripped_norm = _norm(_strip_summary_prefixes(summary))
    for cand in candidates:
        if not cand:
            continue
        if raw_norm == cand or stripped_norm == cand:
            return True
        # endswith() is the robust catch-all: a prefixed/cloned summary
        # ("L3 - <monitor_name>") still ends with the original monitor_name.
        if raw_norm.endswith(cand) or stripped_norm.endswith(cand):
            return True
    return False


def _jql_escape(value):
    """Escape a text value used inside a quoted Jira JQL string."""
    return str(value or "").replace("\\", "\\\\").replace('"', '\\"')


def search_open_issue(alert):
    """Search non-Done Jira issues by exact canonical event_title."""
    incoming_title = canonical_event_title(
        alert.get("event_title") or alert.get("monitor_name")
    )
    if not incoming_title:
        print("=== JIRA SEARCH BLOCKED: event_title is empty ===")
        return None

    jql = (
        f'project = "{_jql_escape(PROJECT_KEY)}" '
        f'AND statusCategory != Done ORDER BY created DESC'
    )
    print("=== DYNAMODB/JIRA EVENT TITLE ===", incoming_title)
    print("=== JIRA SEARCH JQL ===", jql)

    search_url = f"{JIRA_URL}/rest/api/3/search/jql"
    next_page_token = None
    matches = []
    max_pages = int(os.environ.get("JIRA_SEARCH_MAX_PAGES", "100"))

    for page_number in range(1, max_pages + 1):
        payload = {
            "jql": jql,
            "maxResults": 100,
            "fields": ["summary", "status", "created"],
        }
        if next_page_token:
            payload["nextPageToken"] = next_page_token

        response = requests.post(
            search_url,
            auth=AUTH,
            headers=HEADERS,
            json=payload,
            timeout=30,
        )
        print(f"=== JIRA SEARCH PAGE {page_number} STATUS ===", response.status_code)
        response.raise_for_status()
        data = response.json()

        for issue in data.get("issues", []) or []:
            fields = issue.get("fields", {}) or {}
            summary = str(fields.get("summary") or "").strip()
            # Remove configured Jira operational prefixes first, then [TEST].
            jira_title = canonical_event_title(_strip_summary_prefixes(summary))
            if jira_title.lower() == incoming_title.lower():
                matches.append({
                    "key": issue.get("key"),
                    "summary": summary,
                    "status": (fields.get("status", {}) or {}).get("name", ""),
                    "created": fields.get("created", "") or "",
                })
                print(
                    f"=== EXACT EVENT-TITLE OPEN MATCH: {issue.get('key')} | "
                    f"summary={summary} ==="
                )

        if matches:
            break
        next_page_token = data.get("nextPageToken")
        if data.get("isLast") is True or not next_page_token:
            break

    if not matches:
        print("=== NO EXACT EVENT-TITLE NON-DONE JIRA TICKET FOUND ===")
        return None

    matches.sort(key=lambda item: item.get("created", ""), reverse=True)
    selected = matches[0]
    print(f"=== EXISTING OPEN TICKET SELECTED: {selected['key']} ===")
    return selected["key"]


def acquire_create_lock(alert, lock_seconds=120):
    """Prevent concurrent Lambda invocations from both creating a Jira ticket."""
    alert_key = build_alert_key(alert)
    now = int(datetime.now(tz=timezone.utc).timestamp())
    lock_until = now + lock_seconds
    try:
        _dedup_table.update_item(
            Key={"alert_key": alert_key},
            UpdateExpression="SET #clu = :until, #clo = :owner",
            ConditionExpression="attribute_not_exists(#clu) OR #clu < :now",
            ExpressionAttributeNames={
                "#clu": "create_lock_until",
                "#clo": "create_lock_owner",
            },
            ExpressionAttributeValues={
                ":until": lock_until,
                ":now": now,
                ":owner": f"lambda-{now}",
            },
        )
        print(f"=== CREATE LOCK ACQUIRED for {alert_key} until {lock_until} ===")
        return True
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "ConditionalCheckFailedException":
            print(f"=== CREATE LOCK NOT ACQUIRED for {alert_key}; another invocation owns it ===")
            return False
        raise


def release_create_lock(alert):
    alert_key = build_alert_key(alert)
    try:
        _dedup_table.update_item(
            Key={"alert_key": alert_key},
            UpdateExpression="REMOVE #clu, #clo",
            ExpressionAttributeNames={
                "#clu": "create_lock_until",
                "#clo": "create_lock_owner",
            },
        )
        print(f"=== CREATE LOCK RELEASED for {alert_key} ===")
    except Exception as exc:
        print(f"=== WARN: could not release create lock for {alert_key}: {exc} ===")



# ==================================================
# DATADOG MONITOR LINKS FOR JIRA DESCRIPTION/COMMENTS (V116)
# ==================================================

DATADOG_SITE = os.environ.get("DATADOG_SITE", "https://app.datadoghq.com").rstrip("/")


def _valid_http_url(value):
    value = str(value or "").strip().replace("&amp;", "&")
    return value if re.match(r"^https?://", value, re.IGNORECASE) else ""


def _first_match(patterns, text):
    for pattern in patterns:
        match = re.search(pattern, text or "", re.IGNORECASE | re.DOTALL)
        if match:
            return _valid_http_url(match.group(1))
    return ""


def get_datadog_monitor_links(alert):
    """Return monitor-specific Datadog links for every alert.

    Existing webhook URLs are preferred because they preserve group, event_id,
    from_ts and to_ts. Missing Monitor Status/Edit URLs are built from monitor_id.
    """
    alert = alert or {}
    message = str(alert.get("event_message") or alert.get("alert_text") or "")
    direct_link = _valid_http_url(alert.get("link") or alert.get("event_link"))
    monitor_id = str(alert.get("monitor_id") or "").strip()

    snapshot_url = _first_match([
        r"!\[[^\]]*Metric\s+Graph[^\]]*\]\((https?://[^)\s]+)\)",
        r"(https?://snapshot\.datadoghq\.[^\s)\]]+)"
    ], message)

    monitor_status_url = _first_match([
        r"\[Monitor\s+Status\]\((https?://[^)]+)\)",
        r"\[!\[[^\]]*Metric\s+Graph[^\]]*\]\([^)]+\)\]\((https?://[^)]+)\)",
        r"(https?://[^\s)\]]+/monitors/\d+[^\s)\]]*)"
    ], message)

    if not monitor_status_url and "/monitors/" in direct_link:
        monitor_status_url = direct_link
    if not monitor_status_url and monitor_id and monitor_id.lower() not in {"n/a", "none"}:
        monitor_status_url = f"{DATADOG_SITE}/monitors/{monitor_id}"

    edit_monitor_url = _first_match([
        r"\[Edit\s+Monitor\]\((https?://[^)]+)\)",
        r"(https?://[^\s)\]]+/monitors/\d+/edit[^\s)\]]*)"
    ], message)
    if not edit_monitor_url and monitor_id and monitor_id.lower() not in {"n/a", "none"}:
        edit_monitor_url = f"{DATADOG_SITE}/monitors/{monitor_id}/edit"

    related_logs_url = _first_match([
        r"\[Related\s+Logs\]\((https?://[^)]+)\)",
        r"(https?://[^\s)\]]+/logs\?[^\s)\]]*)"
    ], message)

    return {
        "metric_graph": snapshot_url,
        "monitor_status": monitor_status_url,
        "edit_monitor": edit_monitor_url,
        "related_logs": related_logs_url,
    }


def build_datadog_links_adf(alert):
    """Fallback ADF block using the requested Datadog Markdown-style labels.

    This is appended to both descriptions and comments. It guarantees monitor-wise
    links even when Datadog omits all or part of the standard event-message footer.
    """
    links = get_datadog_monitor_links(alert)
    blocks = []

    if links["metric_graph"] and links["monitor_status"]:
        blocks.append({"type": "paragraph", "content": [
            _make_text_node("[![Metric Graph]("),
            _make_text_node(links["metric_graph"], [
                {"type": "link", "attrs": {"href": links["metric_graph"]}}
            ]),
            _make_text_node(")]("),
            _make_text_node(links["monitor_status"], [
                {"type": "link", "attrs": {"href": links["monitor_status"]}}
            ]),
            _make_text_node(")"),
        ]})
    elif links["metric_graph"]:
        blocks.append({"type": "paragraph", "content": [
            _make_text_node("![Metric Graph]("),
            _make_text_node(links["metric_graph"], [
                {"type": "link", "attrs": {"href": links["metric_graph"]}}
            ]),
            _make_text_node(")"),
        ]})

    footer = []
    footer_items = [
        ("Monitor Status", links["monitor_status"]),
        ("Edit Monitor", links["edit_monitor"]),
        ("Related Logs", links["related_logs"]),
    ]
    for label, url in footer_items:
        if not url:
            continue
        if footer:
            footer.append(_make_text_node(" · "))
        footer.extend([
            _make_text_node(f"[[{label}]("),
            _make_text_node(url, [{"type": "link", "attrs": {"href": url}}]),
            _make_text_node(")]"),
        ])
    if footer:
        blocks.append({"type": "paragraph", "content": footer})

    if not blocks:
        print("=== DATADOG LINKS: no usable monitor_id or URLs found ===")
        return []

    print("=== DATADOG LINKS V117: Markdown-style monitor links appended ===")
    print(json.dumps(links, indent=2))
    return [{"type": "rule"}] + blocks


# ==================================================
# ADF DESCRIPTION / COMMENT / CREATE
# ==================================================

def build_description_adf(alert):
    # IMPORTANT: Jira receives the complete original Datadog event_message.
    # Do not call _clean_email_event_message here. Metric Graph, metric text,
    # last-triggered text, Monitor Status, Edit Monitor and Related Logs remain.
    event_message = alert.get("event_message", "")
    if event_message:
        print("=== JIRA DESCRIPTION: preserving full Datadog metric/footer block ===")
        content = markdown_to_adf(event_message)
    else:
        content = [
            {"type": "paragraph", "content": [
                {"type": "text", "text": "🚨 Datadog Monitor Alert 🚨",
                 "marks": [{"type": "strong"}]}
            ]},
            {"type": "paragraph", "content": [
                {"type": "text", "text": "Triggered At: ", "marks": [{"type": "strong"}]},
                {"type": "text", "text": alert.get("triggered_at", "N/A")}
            ]},
            {"type": "paragraph", "content": [
                {"type": "text", "text": "Host: ", "marks": [{"type": "strong"}]},
                {"type": "text", "text": alert.get("host", "N/A")}
            ]},
            {"type": "paragraph", "content": [
                {"type": "text", "text": "Current Value: ", "marks": [{"type": "strong"}]},
                {"type": "text", "text": str(alert.get("current_value", "N/A"))}
            ]},
            {"type": "paragraph", "content": [
                {"type": "text", "text": "Warning Level: ", "marks": [{"type": "strong"}]},
                {"type": "text", "text": str(alert.get("warning_level", "N/A"))}
            ]},
            {"type": "paragraph", "content": [
                {"type": "text", "text": "Threshold: ", "marks": [{"type": "strong"}]},
                {"type": "text", "text": str(alert.get("threshold", "N/A"))}
            ]},
        ]
    # V118: Do not append a second Datadog link block. The original event_message
    # already places Metric Graph above the metric and footer links below trigger time.
    return {"type": "doc", "version": 1, "content": content}


def add_comment(issue_key, alert):
    timestamp = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    # IMPORTANT: comments receive the full original Datadog event_message.
    event_message = alert.get("event_message", "")
    if event_message:
        print("=== JIRA COMMENT: preserving full Datadog metric/footer block ===")
    content = [
        {"type": "paragraph", "content": [
            {"type": "text",
             "text": f"🔁 Repeated Datadog Alert Received  ({timestamp})",
             "marks": [{"type": "strong"}]}
        ]},
        {"type": "rule"}
    ]
    if event_message:
        content.extend(markdown_to_adf(event_message))
    else:
        content.append({"type": "paragraph",
                        "content": [{"type": "text", "text": "No event message provided."}]})

    # V118: Do not append duplicate graph/footer links to repeated-alert comments.
    jira_payload = {"body": {"type": "doc", "version": 1, "content": content}}
    print("=== COMMENT PAYLOAD ===")
    print(json.dumps(jira_payload, indent=2))
    response = requests.post(
        f"{JIRA_URL}/rest/api/3/issue/{issue_key}/comment",
        auth=AUTH, headers=HEADERS, json=jira_payload
    )
    print("=== COMMENT STATUS ===", response.status_code)
    print("=== COMMENT RESPONSE ===", response.text)
    response.raise_for_status()


# ==================================================
# DATADOG PRIORITY -> JIRA PRIORITY MAPPING (V119)
# ==================================================

JIRA_PRIORITY_MAP = {
    "P1": os.environ.get("JIRA_PRIORITY_P1", "Highest"),
    "P2": os.environ.get("JIRA_PRIORITY_P2", "High"),
    "P3": os.environ.get("JIRA_PRIORITY_P3", "Medium"),
    "P4": os.environ.get("JIRA_PRIORITY_P4", "Low"),
    "P5": os.environ.get("JIRA_PRIORITY_P5", "Lowest"),
    "NOT_DEFINED": os.environ.get("JIRA_PRIORITY_NOT_DEFINED", "None"),
}


def resolve_jira_priority(alert):
    """Map Datadog priority tags to Jira priority names.

    Datadog -> Jira:
      P1 (Critical) -> Highest
      P2 (High)     -> High
      P3 (Medium)   -> Medium
      P4 (Low)      -> Low
      P5 (Info)     -> Lowest
      Not Defined   -> None
    """
    datadog_priority = resolve_monitor_priority(alert)
    jira_priority = JIRA_PRIORITY_MAP.get(
        datadog_priority,
        JIRA_PRIORITY_MAP["NOT_DEFINED"],
    )
    print(json.dumps({
        "PRIORITY_MAPPING": True,
        "datadog_priority": datadog_priority,
        "jira_priority": jira_priority,
    }, indent=2))
    return jira_priority


def update_issue_priority(issue_key, alert):
    """Synchronize an existing Jira issue priority with the Datadog alert."""
    if not issue_key:
        return False

    jira_priority = resolve_jira_priority(alert)
    payload = {"fields": {"priority": {"name": jira_priority}}}

    response = requests.put(
        f"{JIRA_URL}/rest/api/3/issue/{issue_key}",
        auth=AUTH,
        headers=HEADERS,
        json=payload,
        timeout=30,
    )
    print(
        f"=== JIRA PRIORITY UPDATE: issue={issue_key}, "
        f"priority={jira_priority}, status={response.status_code} ==="
    )
    if response.status_code not in (200, 204):
        print(f"=== JIRA PRIORITY UPDATE RESPONSE === {response.text}")
    response.raise_for_status()
    return True


def create_issue(alert):
    print("=== CREATE ISSUE DATA ===")
    print(json.dumps(alert, indent=2))
    summary = alert.get("monitor_name", "Datadog Alert")[:255]
    jira_priority = resolve_jira_priority(alert)
    payload = {
        "fields": {
            "project": {"key": PROJECT_KEY},
            "summary": summary,
            "issuetype": {"name": "Alert / Incident"},
            "priority": {"name": jira_priority},
            "labels": ["datadog"],
            "description": build_description_adf(alert)
        }
    }
    print("=== JIRA PAYLOAD ===")
    print(json.dumps(payload, indent=2))
    response = requests.post(
        f"{JIRA_URL}/rest/api/3/issue",
        auth=AUTH, headers=HEADERS, json=payload
    )
    print("=== CREATE STATUS ===", response.status_code)
    print("=== CREATE RESPONSE ===", response.text)
    response.raise_for_status()
    issue_key = response.json()["key"]
    print(f"JIRA ISSUE CREATED: {issue_key}")
    return issue_key


# ==================================================
# AWS SES EMAIL NOTIFICATION CONFIGURATION
# ==================================================

SES_ENABLED = os.environ.get("SES_ENABLED", "false").strip().lower() == "true"
SES_REGION = os.environ.get("SES_REGION", os.environ.get("AWS_REGION", "us-east-1"))

SES_FROM_EMAIL = os.environ.get("SES_FROM_EMAIL", "").strip()
SES_FROM_NAME = os.environ.get("SES_FROM_NAME", "Datadog Alerting").strip()

SES_TO_EMAILS = os.environ.get("SES_TO_EMAILS", "").strip()
SES_CC_EMAILS = os.environ.get("SES_CC_EMAILS", "").strip()
SES_BCC_EMAILS = os.environ.get("SES_BCC_EMAILS", "").strip()
SES_REPLY_TO_EMAILS = os.environ.get("SES_REPLY_TO_EMAILS", "").strip()

SES_SUBJECT_INCLUDE_ACTION = os.environ.get("SES_SUBJECT_INCLUDE_ACTION", "false").strip().lower() == "true"

DATADOG_LOGO_URL = os.environ.get("DATADOG_LOGO_URL", "").strip()
DATADOG_MONITOR_STATUS_URL = os.environ.get("DATADOG_MONITOR_STATUS_URL", "").strip()
DATADOG_EDIT_MONITOR_URL = os.environ.get("DATADOG_EDIT_MONITOR_URL", "").strip()
DATADOG_RELATED_LOGS_URL = os.environ.get("DATADOG_RELATED_LOGS_URL", "").strip()

SES_NOTIFY_ON_ACTIONS = set(
    x.strip().lower()
    for x in os.environ.get(
        "SES_NOTIFY_ON_ACTIONS",
        "issue_created,comment_added"
    ).split(",")
    if x.strip()
)

_ses_client = boto3.client("ses", region_name=SES_REGION)

EMAIL_ROUTING_CSV_FILE = os.environ.get(
    "EMAIL_ROUTING_CSV_FILE", "datadog_monitor_email_routes.csv"
).strip()
EMAIL_ROUTING_FALLBACK_ENABLED = os.environ.get(
    "EMAIL_ROUTING_FALLBACK_ENABLED", "false"
).strip().lower() == "true"
# ==================================================
# AWS SES EMAIL HELPERS - DATADOG STYLE TEMPLATE
# ==================================================

def _split_emails(value):
    if not value:
        return []
    return [x.strip() for x in value.split(",") if x.strip()]


def _html_escape(value):
    if value is None:
        return ""
    return (
        str(value)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )


def _short_text(value, limit=2500):
    if not value:
        return "N/A"
    value = str(value)
    if len(value) <= limit:
        return value
    return value[:limit] + "... truncated"


def _clean_priority(priority):
    priority = str(priority or "").strip()
    if not priority or priority.upper() == "N/A":
        return "P3"
    priority = priority.upper()
    if priority.startswith("P"):
        return priority
    return f"P{priority}"


def _clean_status(alert):
    status = str(alert.get("alert_status") or alert.get("event_type") or "Triggered").strip()
    status_lower = status.lower()

    if "recover" in status_lower:
        return "Recovered"
    if "warn" in status_lower:
        return "Warn"
    if "no data" in status_lower or "nodata" in status_lower:
        return "No Data"
    if "trigger" in status_lower or status_lower in ("alert", "query_alert_monitor"):
        return "Triggered"

    return status[:40]


def _source_with_display_name():
    if SES_FROM_NAME:
        safe_name = SES_FROM_NAME.replace('"', "")
        return f'"{safe_name}" <{SES_FROM_EMAIL}>'
    return SES_FROM_EMAIL


def _get_runbook_url(alert):
    event_message = alert.get("event_message") or alert.get("alert_text") or ""
    match = re.search(r"https?://[^\s\)\]\}<>\"]+", event_message)
    if match:
        return match.group(0).rstrip(".,;")
    return ""


def _extract_service_from_alert(alert):
    scope = alert.get("scope") or ""
    monitor_name = alert.get("monitor_name") or ""
    event_title = alert.get("event_title") or ""
    tags = alert.get("tags") or ""

    for source in [scope, tags, monitor_name, event_title]:
        match = re.search(r"(app/[A-Za-z0-9._:/\-]+)", source)
        if match:
            return match.group(1)

    host = alert.get("host")
    if host and host != "unknown":
        return host

    return "N/A"


def _metric_line(alert):
    alert_query = alert.get("alert_query") or ""
    scope = alert.get("scope") or ""
    current_value = str(alert.get("current_value", "N/A"))
    threshold = str(alert.get("threshold", "N/A"))

    metric_name = "Datadog monitor metric"
    metric_match = re.search(r":([a-zA-Z0-9_.]+)\{", alert_query)
    if metric_match:
        metric_name = metric_match.group(1)

    if scope and scope != "N/A":
        return (
            f"{metric_name} over {scope} was > {threshold} "
            f"in total during the last 5m. Latest evaluation: {current_value}"
        )

    return (
        f"{metric_name} was > {threshold} "
        f"during the last 5m. Latest evaluation: {current_value}"
    )


def resolve_monitor_priority(alert):
    """Resolve email priority exclusively from priority:p1-p5 tags."""
    tags = (alert or {}).get("tags") or ""
    values = (
        [str(value).strip() for value in tags]
        if isinstance(tags, (list, tuple, set))
        else [value.strip() for value in str(tags).split(",")]
    )
    for tag in values:
        match = re.fullmatch(r"priority\s*:\s*(p?[1-5])", tag, re.IGNORECASE)
        if match:
            value = match.group(1).upper()
            priority = value if value.startswith("P") else f"P{value}"
            print(f"=== SES PRIORITY FROM TAGS: tag={tag!r}, resolved={priority} ===")
            return priority
    print(f"=== SES PRIORITY WARNING: no priority:p1-p5 tag; fallback=P3; tags={tags!r} ===")
    return "P3"


def _email_transition(action, alert):
    """Accept only real Datadog transitions; event_type=query_alert_monitor is not one."""
    allowed = {
        "triggered": "Triggered", "re-triggered": "Re-Triggered",
        "retriggered": "Re-Triggered", "renotify": "Re-Triggered",
        "recovered": "Recovered", "warn": "Warn", "re-warn": "Re-Warn",
        "no data": "No Data", "re-no data": "Re-No Data"
    }
    for field in ("alert_transition", "transition"):
        raw=str((alert or {}).get(field) or '').strip()
        if raw.lower() in allowed:
            return allowed[raw.lower()]
    return "Re-Triggered" if action == "comment_added" else "Triggered"


def _email_title(alert):
    title=str((alert or {}).get('monitor_name') or (alert or {}).get('event_title') or 'Datadog Monitor Alert').strip()
    title=re.sub(r"^\s*\[\s*TEST\s*\]\s*", "", title, flags=re.I)
    title=re.sub(r"^\s*\[(Triggered|Recovered|Warn|No Data).*?\]\s*", "", title, flags=re.I)
    return title


def build_ses_subject(action, alert=None, issue_key=None):
    alert=alert or {}
    subject=f"[{resolve_monitor_priority(alert)}] {_email_transition(action, alert)}: {_email_title(alert)}"
    if SES_SUBJECT_INCLUDE_ACTION and issue_key:
        subject += f" | Jira {issue_key}"
    return subject[:250]


def _clean_email_event_message(value):
    """Clean SES copy only; Jira retains the full original event_message."""
    if not value:
        return ""
    text = str(value).replace("\r\n", "\n").replace("\r", "\n")

    for pattern in [
        r"(?is)\n?\s*\[!\[\s*Metric\s+Graph\s*\].*$",
        r"(?is)\n?\s*\[\[?\s*Metric\s+Graph\s*\]?\].*$",
        r"(?is)\n?\s*The\s+monitor\s+was\s+last\s+triggered\b.*$",
        r"(?is)\n?\s*\[\[?\s*Monitor\s+Status\s*\]?\].*$",
    ]:
        text = re.sub(pattern, "", text)

    duplicate_lines = [
        r"^\s*[🚨\s]*Datadog\s+Monitor\s+Alert[🚨\s]*\s*$",
        r"^\s*\*{0,2}Triggered\s+At\s*:\*{0,2}.*$",
        r"^\s*\*{0,2}Affected\s+Environment\s*:\*{0,2}.*$",
        r"^\s*\*{0,2}affected\s+service\s*:\*{0,2}.*$",
        r"^\s*-?\s*\*{0,2}Current\s+Value\s*:\*{0,2}.*$",
        r"^\s*-?\s*\*{0,2}Warning\s+Level\s*:\*{0,2}.*$",
        r"^\s*-?\s*\*{0,2}Threshold\s*:\*{0,2}.*$",
    ]

    cleaned = []
    skip_runbook_value = False
    for line in text.split("\n"):
        stripped = line.strip()
        if any(re.match(p, line, re.IGNORECASE) for p in duplicate_lines):
            continue
        if re.match(r"^\s*\*{0,2}Reference\s+runbook\s*:\s*\*{0,2}\s*$", line, re.IGNORECASE):
            skip_runbook_value = True
            continue
        if skip_runbook_value:
            if not stripped:
                continue
            if re.match(r"^(https?://|\[.+\]\(https?://)", stripped, re.IGNORECASE):
                skip_runbook_value = False
                continue
            skip_runbook_value = False
        if re.fullmatch(r"\[!\[?\s*", stripped):
            continue
        cleaned.append(line.rstrip())

    return re.sub(r"\n{3,}", "\n\n", "\n".join(cleaned)).strip()


def _email_message_to_html(value):
    """Render limited monitor markdown safely without showing ** markers."""
    escaped = _html_escape(value or "")

    # Convert markdown links after escaping.
    escaped = re.sub(
        r"\[([^\]]+)\]\((https?://[^)]+)\)",
        r'<a href="\2" style="color:#1769e0;text-decoration:underline;">\1</a>',
        escaped,
    )

    # Convert simple markdown bold to HTML bold.
    escaped = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", escaped)
    return escaped.replace("\n", "<br>")


def _std_scope_pairs(alert):
    scope = str((alert or {}).get("scope") or "").strip()
    result, seen = [], set()
    for token in scope.split(","):
        token = token.strip()
        if ":" not in token:
            continue
        key, value = token.split(":", 1)
        key, value = key.strip().lower(), value.strip()
        if key and value and key not in seen:
            result.append((key, value))
            seen.add(key)
    return result


def _std_resource_rows(alert):
    pairs = _std_scope_pairs(alert)
    data = dict(pairs)
    labels = {
        "host": "Host", "name": "Name", "instance": "Instance",
        "instance_id": "Instance ID", "instanceid": "Instance ID",
        "apiname": "API Name", "resource": "API Resource", "stage": "Stage",
        "functionname": "Lambda Function", "function_name": "Lambda Function",
        "pod": "Pod", "pod_name": "Pod", "kube_namespace": "Namespace",
        "kube_cluster_name": "Cluster", "service": "Service",
        "env": "Environment", "environment": "Environment", "region": "Region",
        "account_id": "AWS Account", "loadbalancer": "Load Balancer",
        "targetgroup": "Target Group", "dbinstanceidentifier": "Database Instance",
        "queue": "Queue", "topic": "Topic"
    }
    order = [
        "host", "name", "instance_id", "instanceid", "instance",
        "apiname", "resource", "stage", "functionname", "function_name",
        "pod_name", "pod", "kube_namespace", "kube_cluster_name", "service",
        "environment", "env", "region", "account_id", "loadbalancer",
        "targetgroup", "dbinstanceidentifier", "queue", "topic"
    ]
    rows, used = [], set()
    for key in order:
        if data.get(key) and key not in used:
            rows.append((labels.get(key, key.replace("_", " ").title()), data[key]))
            used.add(key)
    for key, value in pairs:
        if key not in used:
            rows.append((labels.get(key, key.replace("_", " ").title()), value))
            used.add(key)
    if not rows:
        host = str((alert or {}).get("host") or "").strip()
        if host and host.lower() not in {"n/a", "unknown", "none"}:
            rows.append(("Host", host))
    return rows


def _std_environment(alert):
    data = dict(_std_scope_pairs(alert))
    return str((alert or {}).get("environment") or data.get("environment") or data.get("env") or "N/A")


def _std_service(alert):
    data = dict(_std_scope_pairs(alert))
    for key in ("service", "apiname", "functionname", "function_name", "pod_name", "pod", "host", "dbinstanceidentifier", "loadbalancer"):
        if data.get(key):
            return data[key]
    return str((alert or {}).get("service") or (alert or {}).get("host") or "N/A")


def _email_scope_rows(alert):
    labels={
        'host':'Host','name':'Name','apiname':'API Name','resource':'API Resource','stage':'Stage',
        'pod_name':'Pod','pod':'Pod','kube_namespace':'Namespace','kube_cluster_name':'Cluster',
        'functionname':'Lambda Function','function_name':'Lambda Function','service':'Service',
        'environment':'Environment','env':'Environment','region':'Region','account_id':'AWS Account',
        'loadbalancer':'Load Balancer','targetgroup':'Target Group','dbinstanceidentifier':'Database Instance'
    }
    rows=[]
    for token in str((alert or {}).get('scope') or '').split(','):
        token=token.strip()
        if ':' not in token: continue
        key,value=token.split(':',1)
        key,value=key.strip().lower(),value.strip()
        if key and value:
            rows.append((labels.get(key,key.replace('_',' ').title()),value))
    if not rows:
        host=str((alert or {}).get('host') or '').strip()
        if host and host.lower() not in {'n/a','unknown','none'}: rows.append(('Host',host))
    return rows


def _email_plain_message(value):
    text=str(value or '').replace('\r\n','\n').replace('\r','\n')
    # Remove Datadog-only recipient handles and raw graph/footer in SES copy.
    text=re.sub(r'(?im)^\s*@(?:webhook|teams|case|[\w.+-]+@)[^\n]*$', '', text)
    text=re.sub(r'(?is)\n?\s*\[!?\[?\s*Metric\s+Graph.*$', '', text)
    text=re.sub(r'(?is)\n?\s*The monitor was last triggered.*$', '', text)
    text=re.sub(r'\n{3,}','\n\n',text).strip()
    return text


def build_ses_body(action, alert=None, issue_key=None, reason=None, error=None):
    alert=alert or {}
    priority=resolve_monitor_priority(alert)
    headline=f"[{priority}] {_email_transition(action, alert)}: {_email_title(alert)}"
    triggered=str(alert.get('triggered_at') or 'N/A')
    environment=str(alert.get('environment') or extract_tag(alert.get('tags',''),'environment') or extract_tag(alert.get('tags',''),'env') or 'N/A')
    rows=_email_scope_rows(alert)
    resource=dict((label,value) for label,value in rows)
    service=str(alert.get('service') or resource.get('Service') or resource.get('API Name') or resource.get('Lambda Function') or resource.get('Pod') or resource.get('Host') or 'N/A')
    current=str(alert.get('current_value') or alert.get('trigger_value') or 'N/A')
    warning=str(alert.get('warning_level') or alert.get('warning_threshold') or 'N/A')
    threshold=str(alert.get('threshold') or 'N/A')
    message=_email_plain_message(alert.get('event_message') or alert.get('alert_text') or '')
    runbook=str(_get_runbook_url(alert) or '')
    event_url=str(alert.get('link') or alert.get('event_link') or '')
    jira_url=f"{JIRA_URL}/browse/{issue_key}" if issue_key else ''

    esc=lambda v:_html_escape(str(v or ''))
    rows_html=''.join(f'<tr><td style="padding:5px 14px 5px 0;font-weight:700;white-space:nowrap">{esc(k)}</td><td style="padding:5px 0;word-break:break-word">{esc(v)}</td></tr>' for k,v in rows)
    if not rows_html: rows_html='<tr><td>Resource details not supplied</td></tr>'
    message_html=esc(message).replace('\n','<br>')
    runbook_html=f'<a href="{esc(runbook)}">{esc(runbook)}</a>' if runbook else 'N/A'
    jira_html=f'<p><b>Jira Ticket:</b> <a href="{esc(jira_url)}">{esc(issue_key)}</a></p>' if issue_key else ''
    button=f'<p style="margin-top:28px"><a href="{esc(event_url)}" style="display:block;text-align:center;background:#2d6fd6;color:white;text-decoration:none;padding:16px;border-radius:4px;font-weight:700">View Event in Datadog</a></p>' if event_url else ''

    html=f"""<!doctype html><html><body style="margin:0;background:#f5f6f8;font-family:Arial,sans-serif;color:#222">
<table width="100%" cellpadding="0" cellspacing="0" style="padding:24px 8px"><tr><td align="center"><table width="100%" cellpadding="0" cellspacing="0" style="max-width:920px;background:white;border:1px solid #e5e7eb">
<tr><td style="padding:32px;text-align:center;color:#6f2da8;font-size:26px;font-weight:800">DATADOG</td></tr><tr><td style="height:8px;background:#ef174c"></td></tr>
<tr><td style="padding:40px"><h1 style="font-size:30px;line-height:1.25;word-break:break-word">{esc(headline)}</h1><hr style="border:0;border-top:1px solid #ddd;margin:30px 0">
<h2 style="font-size:18px">Datadog Monitor Alert</h2><table cellpadding="0" cellspacing="0" style="font-size:15px;line-height:1.5">
<tr><td style="font-weight:700;padding-right:14px">Triggered At:</td><td>{esc(triggered)} (UTC timezone)</td></tr><tr><td style="font-weight:700;padding-right:14px">Affected Environment:</td><td>{esc(environment)}</td></tr>
<tr><td style="font-weight:700;padding-right:14px">Affected Service:</td><td>{esc(service)}</td></tr><tr><td style="font-weight:700;padding-right:14px">Current Value:</td><td>{esc(current)}</td></tr>
<tr><td style="font-weight:700;padding-right:14px">Warning Level:</td><td>{esc(warning)}</td></tr><tr><td style="font-weight:700;padding-right:14px">Threshold:</td><td>{esc(threshold)}</td></tr></table>
<h3 style="margin-top:28px">Affected Resource</h3><table width="100%" cellpadding="0" cellspacing="0" style="background:#f8f9fb;border:1px solid #e8eaf0;padding:12px 16px">{rows_html}</table>
{f'<div style="margin-top:26px;line-height:1.6">{message_html}</div>' if message_html else ''}<p style="margin-top:26px"><b>Reference runbook:</b><br>{runbook_html}</p>{jira_html}{button}
</td></tr><tr><td style="padding:28px;text-align:center;color:#999;font-size:11px;border-top:1px solid #eee">This alert was raised by account Rheem Manufacturing<br>©2026 Datadog Inc</td></tr>
</table></td></tr></table></body></html>"""
    resource_text='\n'.join(f'{k}: {v}' for k,v in rows) or 'Resource details not supplied'
    text=f"""{headline}

Datadog Monitor Alert
Triggered At: {triggered} (UTC timezone)
Affected Environment: {environment}
Affected Service: {service}
Current Value: {current}
Warning Level: {warning}
Threshold: {threshold}

Affected Resource
{resource_text}

{message}

Reference runbook: {runbook or 'N/A'}
Jira Ticket: {issue_key or 'N/A'}
Datadog Event: {event_url or 'N/A'}
Automation Action: {action}
Reason: {reason or 'N/A'}"""
    if error: text += f'\nAutomation Error: {error}'
    return text.strip(),html.strip()


def _email_routing_csv_path():
    """Return the route CSV packaged beside the Lambda source file."""
    if os.path.isabs(EMAIL_ROUTING_CSV_FILE):
        return EMAIL_ROUTING_CSV_FILE
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, EMAIL_ROUTING_CSV_FILE)


def _parse_csv_emails(value):
    """Accept semicolon or comma-separated addresses from the CSV cell."""
    return sorted({
        item.strip().lower()
        for item in re.split(r"[;,]", str(value or ""))
        if item.strip()
    })


def get_monitor_alert_emails(alert):
    """Read alert_emails from the packaged CSV by exact monitor_id."""
    alert = alert or {}
    monitor_id = str(alert.get("monitor_id") or "").strip()
    csv_path = _email_routing_csv_path()
    print(
        f"=== SES CSV ROUTING START: monitor_id={monitor_id or '(missing)'} "
        f"file={csv_path} ==="
    )

    if not monitor_id or monitor_id.upper() == "UNKNOWN":
        print("=== SES CSV ROUTING FAILED: monitor_id missing/UNKNOWN ===")
        return _split_emails(SES_TO_EMAILS) if EMAIL_ROUTING_FALLBACK_ENABLED else []

    try:
        with open(csv_path, "r", encoding="utf-8-sig", newline="") as handle:
            for row in csv.DictReader(handle):
                if str(row.get("monitor_id") or "").strip() != monitor_id:
                    continue

                enabled = str(row.get("enabled", "true")).strip().lower()
                if enabled not in {"true", "1", "yes", "y"}:
                    print(f"=== SES CSV ROUTING SKIP: enabled=false for monitor_id={monitor_id} ===")
                    return []

                recipients = _parse_csv_emails(row.get("alert_emails", ""))
                print(json.dumps({
                    "SES_ROUTING_RESULT": "FOUND_IN_CSV",
                    "monitor_id": monitor_id,
                    "monitor_name": row.get("monitor_name", ""),
                    "alert_emails": recipients,
                    "recipient_count": len(recipients)
                }, indent=2))
                return recipients

        print(f"=== SES CSV ROUTING FAILED: no row for monitor_id={monitor_id} ===")
        return _split_emails(SES_TO_EMAILS) if EMAIL_ROUTING_FALLBACK_ENABLED else []

    except FileNotFoundError:
        print(f"=== SES CSV ROUTING ERROR: file not found: {csv_path} ===")
        return _split_emails(SES_TO_EMAILS) if EMAIL_ROUTING_FALLBACK_ENABLED else []
    except Exception as exc:
        print(f"=== SES CSV ROUTING ERROR: {type(exc).__name__}: {exc} ===")
        return _split_emails(SES_TO_EMAILS) if EMAIL_ROUTING_FALLBACK_ENABLED else []


def send_ses_email(action, alert=None, issue_key=None, reason=None, error=None):
    """
    Sends Datadog-style email using AWS SES.
    SES failure will not break Jira automation.
    """
    action = str(action or "").strip().lower()
    print(
        f"=== SES FUNCTION ENTERED: action={action}, "
        f"monitor_id={(alert or {}).get('monitor_id')}, issue_key={issue_key} ==="
    )

    if not SES_ENABLED:
        print("=== SES SKIPPED: SES_ENABLED=false ===")
        return None

    allowed_email_actions = {"issue_created", "comment_added"}
    if action not in allowed_email_actions:
        print(f"=== SES SKIPPED: unsupported action={action} ===")
        return None

    to_addresses = get_monitor_alert_emails(alert)
    cc_addresses = []
    bcc_addresses = []
    reply_to_addresses = _split_emails(SES_REPLY_TO_EMAILS)

    if not SES_FROM_EMAIL:
        print("=== SES: SES_FROM_EMAIL missing, skipping")
        return None

    if not to_addresses and not cc_addresses and not bcc_addresses:
        print("=== SES SKIPPED: no alert_emails found for this monitor ===")
        return None

    total_recipients = len(to_addresses) + len(cc_addresses) + len(bcc_addresses)
    if total_recipients > 50:
        print(f"=== SES: recipient count {total_recipients} exceeds SES SendEmail limit 50, skipping")
        return None

    print("=== SES TEMPLATE STAGE: building subject ===")
    subject = build_ses_subject(action, alert, issue_key)
    print(f"=== SES TEMPLATE SUBJECT === {subject}")
    print("=== SES TEMPLATE STAGE: building body ===")
    text_body, html_body = build_ses_body(action, alert, issue_key, reason, error)

    destination = {}
    if to_addresses:
        destination["ToAddresses"] = to_addresses
    if cc_addresses:
        destination["CcAddresses"] = cc_addresses
    if bcc_addresses:
        destination["BccAddresses"] = bcc_addresses

    payload = {
        "Source": _source_with_display_name(),
        "Destination": destination,
        "Message": {
            "Subject": {
                "Data": subject,
                "Charset": "UTF-8"
            },
            "Body": {
                "Text": {
                    "Data": text_body,
                    "Charset": "UTF-8"
                },
                "Html": {
                    "Data": html_body,
                    "Charset": "UTF-8"
                }
            }
        }
    }

    if reply_to_addresses:
        payload["ReplyToAddresses"] = reply_to_addresses

    try:
        print("=== SES: sending Datadog-style email notification ===")
        print(json.dumps({
            "Source": _source_with_display_name(),
            "To": to_addresses,
            "Cc": cc_addresses,
            "BccCount": len(bcc_addresses),
            "Subject": subject,
            "Region": SES_REGION
        }, indent=2))

        response = _ses_client.send_email(**payload)
        message_id = response.get("MessageId")
        print(f"=== SES: email sent successfully, MessageId={message_id}")
        return message_id

    except ClientError as e:
        print("=== SES AWS CLIENT ERROR ===", json.dumps(e.response.get("Error", {}), indent=2))
        return None
    except Exception as e:
        print(f"=== SES UNEXPECTED ERROR: {type(e).__name__}: {e}")
        return None

# ==================================================
# LAMBDA HANDLER
# ==================================================

def is_sns_event(event):
    """Return True for an SNS-shaped Lambda invocation."""
    if not isinstance(event, dict):
        return False
    records = event.get("Records")
    if not isinstance(records, list) or not records:
        return False
    return any(
        isinstance(record, dict)
        and (
            record.get("EventSource") == "aws:sns"
            or record.get("eventSource") == "aws:sns"
            or isinstance(record.get("Sns"), dict)
        )
        for record in records
    )


def is_function_url_event(event):
    """Return True for an AWS Lambda Function URL HTTP API v2 event."""
    if not isinstance(event, dict):
        return False
    request_context = event.get("requestContext") or {}
    return isinstance(request_context.get("http"), dict)


def function_url_request_details(event):
    request_context = (event or {}).get("requestContext") or {}
    http = request_context.get("http") or {}
    headers = (event or {}).get("headers") or {}
    return {
        "method": str(http.get("method") or "").upper(),
        "path": (event or {}).get("rawPath"),
        "source_ip": http.get("sourceIp"),
        "user_agent": http.get("userAgent"),
        "content_type": headers.get("content-type") or headers.get("Content-Type"),
        "body_length": len(str((event or {}).get("body") or "")),
    }


def validate_datadog_alert(alert):
    """Require a usable title or a real monitor ID before DynamoDB processing."""
    if not isinstance(alert, dict):
        return False, "Parsed alert is not a dictionary"

    monitor_name = str(alert.get("monitor_name") or "").strip()
    event_title = str(alert.get("event_title") or "").strip()
    monitor_id = str(alert.get("monitor_id") or "").strip()

    if monitor_name or event_title:
        return True, ""
    if monitor_id and monitor_id.upper() != "UNKNOWN":
        return True, ""

    return False, (
        "monitor_name/event_title are empty and monitor_id is missing/UNKNOWN"
    )


def lambda_handler(event, context):
    alert = None
    ses_message_id = None
    try:
        print("=== VERSION V119 (Datadog-to-Jira priority mapping enabled) ===")
        print("=== RAW LAMBDA EVENT ===")
        print(json.dumps(event, indent=2, default=str))

        if is_sns_event(event):
            print("=== NON-DATADOG SNS EVENT IGNORED ===")
            return {
                "statusCode": 200,
                "headers": {"Content-Type": "application/json"},
                "body": json.dumps({
                    "action": "non_datadog_sns_event_ignored",
                    "reason": "SNS event is not a Datadog Function URL alert"
                })
            }

        if is_function_url_event(event):
            request_details = function_url_request_details(event)
            print("=== FUNCTION URL REQUEST ===")
            print(json.dumps(request_details, indent=2))
            if request_details["method"] != "POST":
                print("=== NON-POST FUNCTION URL REQUEST IGNORED ===")
                return {
                    "statusCode": 200,
                    "headers": {"Content-Type": "application/json"},
                    "body": json.dumps({
                        "action": "health_check",
                        "message": "Lambda is available; only POST alerts are processed"
                    })
                }

        print(json.dumps(event))
        alert = event if "monitor_id" in event else parse_alert(event)

        is_valid, validation_reason = validate_datadog_alert(alert)
        if not is_valid:
            print("=== INVALID DATADOG WEBHOOK IGNORED ===")
            print(f"=== VALIDATION REASON: {validation_reason} ===")
            print(json.dumps(alert, indent=2, default=str))
            return {
                "statusCode": 200,
                "headers": {"Content-Type": "application/json"},
                "body": json.dumps({
                    "action": "invalid_datadog_webhook_ignored",
                    "reason": validation_reason
                })
            }

        canonical_title = canonical_jira_title(
            alert.get("monitor_name") or alert.get("event_title")
        )
        print("=== MONITOR NAME ===", alert.get("monitor_name"))
        print("=== EVENT TITLE ===", alert.get("event_title"))
        print("=== CANONICAL TITLE FOR JIRA ===", canonical_title)
        print("=== ALERT KEY ===", build_alert_key(alert))

        dedup = check_and_track_alert(alert)
        save_alert_metadata(alert)
        decision = dedup["decision"]
        counter = dedup.get("counter")
        print(f"=== DEDUP DECISION: {decision} | counter={counter} | reason={dedup['reason']} ===")
        if decision == "DUPLICATE":
            return {"statusCode": 200, "body": json.dumps({"action": "duplicate_suppressed", "reason": dedup["reason"]})}
        if decision == "SKIP":
            return {"statusCode": 200, "body": json.dumps({"action": "skipped_dedup", "counter": counter, "reason": dedup["reason"]})}

        test_jira_connection()
        existing = search_open_issue(alert)
        if existing:
            print(f"=== OPEN TICKET FOUND: {existing}; COMMENT ONLY ===")
            update_issue_priority(existing, alert)
            add_comment(existing, alert)
            mark_ticket_created(alert, existing)
            ses_message_id = send_ses_email("comment_added", alert, existing, dedup["reason"])
            print(f"=== POST-JIRA SES RESULT: MessageId={ses_message_id} ===")
            return {"statusCode": 200, "body": json.dumps({"action": "comment_added", "issue": existing, "reason": dedup["reason"]})}

        tracked = dedup.get("jira_key")
        if decision == "COMMENT_ON_EXISTING" and tracked and is_ticket_open(tracked) is True:
            print(f"=== TRACKED OPEN TICKET: {tracked}; COMMENT ONLY ===")
            update_issue_priority(tracked, alert)
            add_comment(tracked, alert)
            mark_ticket_created(alert, tracked)
            ses_message_id = send_ses_email("comment_added", alert, tracked, dedup["reason"])
            print(f"=== POST-JIRA SES RESULT: MessageId={ses_message_id} ===")
            return {"statusCode": 200, "body": json.dumps({"action": "comment_added", "issue": tracked, "reason": dedup["reason"]})}

        if not acquire_create_lock(alert):
            return {"statusCode": 200, "body": json.dumps({"action": "create_suppressed_concurrent_invocation"})}
        try:
            final_existing = search_open_issue(alert)
            if final_existing:
                print(f"=== FINAL SEARCH FOUND {final_existing}; COMMENT ONLY ===")
                update_issue_priority(final_existing, alert)
                add_comment(final_existing, alert)
                mark_ticket_created(alert, final_existing)
                ses_message_id = send_ses_email("comment_added", alert, final_existing, dedup["reason"])
                print(f"=== POST-JIRA SES RESULT: MessageId={ses_message_id} ===")
                return {"statusCode": 200, "body": json.dumps({"action": "comment_added", "issue": final_existing, "reason": dedup["reason"]})}

            print("=== NO MATCHING NON-DONE TICKET AFTER FINAL SEARCH; CREATING ===")
            issue_key = create_issue(alert)
            mark_ticket_created(alert, issue_key)
            ses_message_id = send_ses_email("issue_created", alert, issue_key, dedup["reason"])
            print(f"=== POST-JIRA SES RESULT: MessageId={ses_message_id} ===")
            return {"statusCode": 200, "body": json.dumps({"action": "issue_created", "issue": issue_key, "reason": dedup["reason"]})}
        finally:
            release_create_lock(alert)
    except Exception as exc:
        print(f"=== ERROR === {type(exc).__name__}: {exc}")
        return {"statusCode": 500, "body": json.dumps({"error": str(exc)})}