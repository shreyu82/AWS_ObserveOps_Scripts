#!/usr/bin/env python3
"""ClearBlade MQTT connection incident analyzer.

Analyzes downloaded cluster/namespace text logs around an incident to correlate:
- MQTT active-connection drops
- JWT/authentication/reconnect failures
- short-lived monitoring clients such as uptime-kuma
- ClearBlade node/pod activity
- HTTP health, throttling, service timeout, Mongo and GCS/JWT errors

Examples:
  python clearblade_smart_incident_analyzer.py logs.txt
  python clearblade_smart_incident_analyzer.py logs.txt \
      --incident-time 2026-10-07T18:24:00Z --window-minutes 15 \
      --before-connections 24 --after-connections 4 \
      --namespace rheem-ia-staging --outdir rca_output

 User this : python clearblade_mqtt_connection_analyzer.py "Logs-2026-10-08 00_48_51.txt" --incident-time "2026-10-07T18:24:00Z" --window-minutes 15 --before-connections 24 --after-connections 4 --namespace "rheem-ia-staging" --outdir "clearblade_mqtt_rca"
The incident time must match the timestamps in the exported logs. Convert the
Grafana dashboard time to UTC first when the logs use UTC (Z suffix).
"""

import argparse
import csv
import html
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

TS_RE = re.compile(r"(?P<epoch>\d{13})\s+(?P<ts>\d{4}-\d{2}-\d{2}T\S+)\s+(?P<msg>.*)$")
CLIENT_RE = re.compile(r"clientid[: ]+\"?([^,\s\"]+)", re.I)
NODE_RE = re.compile(r"(clearblade-[a-z0-9-]+)\.clearblade-cluster", re.I)
POD_RE = re.compile(r"(?:pod(?:_name)?[=:\s]+|pods/)([a-z0-9][a-z0-9.-]+)", re.I)
HTTP_RE = re.compile(r"\s(?P<status>\d{3})\s+\d+\s+.*?\s(?P<method>GET|POST|PUT|DELETE|PATCH|OPTIONS)\s+(?P<uri>\S+)\s+HTTP/", re.I)
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_.\-]+")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
AUTH_HEADER_RE = re.compile(r"Authorization:\[[^\]]+\]", re.I)

SIGNALS = {
    "mqtt_opened": r"New MQTT connection opened",
    "mqtt_established": r"MQTT Connection established",
    "mqtt_lost": r"MQTT Connection lost",
    "mqtt_cleanup": r"MQTT Connection cleanup successful",
    "mqtt_client_disconnect": r"due to client disconnect",
    "mqtt_closed_network": r"use of closed network connection",
    "mqtt_timeout": r"i/o timeout",
    "mqtt_reset": r"connection reset by peer",
    "mqtt_eof": r"due to error:\s*EOF",
    "hs256_failure": r"HS256 signature validation failed",
    "user_not_logged_in": r"User is not logged in",
    "incorrect_password": r"Incorrect password|hashedPassword is not the hash",
    "ssl_failure": r"SSL handshake failure",
    "http_throttled": r"HTTP Request is throttled",
    "service_timeout": r"Code execution timed out or was killed",
    "double_error": r"DoubleError: error in error handling",
    "gcs_invalid_jwt": r"invalid_grant.*Invalid JWT Signature|Invalid JWT Signature",
    "leader_change": r"became leader|new leader|leader election|lost leadership",
    "hash_ring": r"Consistent Hash Ring",
    "node_stats": r"Node Connection Stats",
    "healthcheck": r"/healthcheck|/api/about",
    "mongo_failure": r"mongo.*(?:fail[^0]|error|timeout|connection refused)",
}
COMPILED = {k: re.compile(v, re.I) for k, v in SIGNALS.items()}


def parse_dt(value):
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def redact(text):
    text = JWT_RE.sub("[REDACTED_TOKEN]", text)
    text = EMAIL_RE.sub("[REDACTED_EMAIL]", text)
    text = AUTH_HEADER_RE.sub("Authorization:[REDACTED]", text)
    return text


def confidence(level, reason):
    return {"level": level, "reason": reason}


def main():
    ap = argparse.ArgumentParser(formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    ap.add_argument("logfile", help="Downloaded cluster/namespace text log")
    ap.add_argument("--incident-time", help="Incident time in log timezone, preferably RFC3339 UTC")
    ap.add_argument("--window-minutes", type=int, default=15, help="Analyze this many minutes before and after incident")
    ap.add_argument("--before-connections", type=int, help="Grafana active connections before drop")
    ap.add_argument("--after-connections", type=int, help="Grafana active connections after drop")
    ap.add_argument("--namespace", default="", help="Expected Kubernetes namespace")
    ap.add_argument("--monitor-client-regex", default=r"^uptime-kuma_", help="Clients excluded as short-lived monitoring checks")
    ap.add_argument("--outdir", default="clearblade_incident_rca")
    ap.add_argument("--no-redact", action="store_true", help="Do not redact tokens/emails in evidence output")
    args = ap.parse_args()

    src = Path(args.logfile)
    if not src.exists():
        raise SystemExit(f"Log file not found: {src}")
    out = Path(args.outdir)
    out.mkdir(parents=True, exist_ok=True)
    incident = parse_dt(args.incident_time)
    monitor_rx = re.compile(args.monitor_client_regex, re.I)

    counts = Counter()
    clients = defaultdict(Counter)
    monitor_clients = Counter()
    problem_clients = Counter()
    nodes = Counter()
    pods = Counter()
    http_status = Counter()
    endpoints = Counter()
    per_minute = defaultdict(Counter)
    evidence = []
    first_ts = last_ts = None
    parsed_lines = selected_lines = 0

    with src.open(encoding="utf-8", errors="replace") as fh:
        for line_no, raw in enumerate(fh, 1):
            raw = raw.rstrip("\n")
            m = TS_RE.search(raw)
            if not m:
                continue
            parsed_lines += 1
            ts_text, msg = m.group("ts"), m.group("msg")
            try:
                row_dt = parse_dt(ts_text)
            except ValueError:
                continue
            if first_ts is None or row_dt < first_ts:
                first_ts = row_dt
            if last_ts is None or row_dt > last_ts:
                last_ts = row_dt
            if incident and abs((row_dt - incident).total_seconds()) > args.window_minutes * 60:
                continue
            selected_lines += 1
            minute = row_dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%MZ")
            cm = CLIENT_RE.search(msg)
            client = cm.group(1) if cm else ""
            nm = NODE_RE.search(msg)
            if nm:
                nodes[nm.group(1)] += 1
            pm = POD_RE.search(msg)
            if pm:
                pods[pm.group(1)] += 1
            hm = HTTP_RE.search(msg)
            if hm:
                http_status[hm.group("status")] += 1
                endpoints[hm.group("uri").split("?")[0]] += 1

            line_signals = []
            for name, rx in COMPILED.items():
                if rx.search(msg):
                    counts[name] += 1
                    per_minute[minute][name] += 1
                    line_signals.append(name)
                    if client:
                        clients[client][name] += 1
            if client:
                if monitor_rx.search(client):
                    monitor_clients[client] += 1
                if any(x in line_signals for x in ("hs256_failure", "user_not_logged_in", "incorrect_password")):
                    problem_clients[client] += 1
            if line_signals and len(evidence) < 1000:
                evidence.append({
                    "line": line_no,
                    "timestamp": ts_text,
                    "minute_utc": minute,
                    "signals": ",".join(line_signals),
                    "client_id": client,
                    "message": msg if args.no_redact else redact(msg),
                })

    graph_drop = None
    if args.before_connections is not None and args.after_connections is not None:
        graph_drop = args.before_connections - args.after_connections

    opened = counts["mqtt_opened"]
    established = counts["mqtt_established"]
    lost = counts["mqtt_lost"]
    auth_fail_signals = counts["hs256_failure"] + counts["user_not_logged_in"] + counts["incorrect_password"]
    non_established = max(opened - established, 0)

    findings = []
    if counts["hs256_failure"]:
        findings.append({
            "priority": 1,
            "finding": "MQTT JWT signature validation failures",
            "confidence": confidence("HIGH", "ClearBlade explicitly logs HS256 signature validation failure and closes the MQTT CONNECT attempt."),
            "evidence": f'{counts["hs256_failure"]} HS256-related log lines across {len(problem_clients)} parsed problem client IDs; {opened} opened versus {established} established connections.',
            "interpretation": "Affected reconnect attempts cannot become active MQTT sessions. This explains failure to recover connections, but does not by itself prove what disconnected previously active sessions.",
            "action": "Trace the token issuer, verify that both ClearBlade pods use the same staging signing secret, expire cached bad tokens, and make clients reauthenticate once before applying reconnect backoff.",
        })
    if lost and monitor_clients:
        findings.append({
            "priority": 2,
            "finding": "Short-lived monitoring MQTT cycles",
            "confidence": confidence("HIGH", "The same monitoring client pattern shows open, establish, client disconnect, lost and cleanup messages."),
            "evidence": f'{lost} lost events and {counts["mqtt_client_disconnect"]} explicit client-disconnect messages; monitoring client regex matched {len(monitor_clients)} client IDs.',
            "interpretation": "Monitoring checks can inflate opened/lost counts and should be separated from production USER connection RCA.",
            "action": "Exclude monitor-client IDs from USER connection panels or place them in a separate series.",
        })
    if counts["gcs_invalid_jwt"]:
        findings.append({
            "priority": 4,
            "finding": "Separate Google Cloud JWT authentication failure",
            "confidence": confidence("HIGH", "The log explicitly contains invalid_grant / Invalid JWT Signature."),
            "evidence": f'{counts["gcs_invalid_jwt"]} matching log lines.',
            "interpretation": "This affects the storage watcher and is separate from MQTT HS256 validation unless investigation proves a shared credential source.",
            "action": "Validate the service-account key, signed assertion and deployed credential version used by the watcher.",
        })

    if graph_drop is not None:
        if graph_drop > 0:
            graph_statement = f"Dashboard input indicates a drop of {graph_drop}, from {args.before_connections} to {args.after_connections}."
        else:
            graph_statement = "Dashboard input does not indicate a positive drop."
    else:
        graph_statement = "No before/after dashboard counts were supplied to the script."

    if graph_drop and non_established:
        delta_comparison = abs(graph_drop - non_established)
        correlation = {
            "graph_drop": graph_drop,
            "opened_not_established": non_established,
            "absolute_difference": delta_comparison,
            "assessment": "Numerically similar" if delta_comparison <= 2 else "Not numerically close",
            "warning": "Numerical similarity is correlation only. It does not prove that failed CONNECT attempts are the same sessions represented by the Grafana drop.",
        }
    else:
        correlation = None

    conclusion_parts = []
    if counts["hs256_failure"]:
        conclusion_parts.append("The strongest log-backed cause for failure to restore USER MQTT sessions is repeated HS256 JWT signature validation failure during MQTT CONNECT.")
    if lost:
        conclusion_parts.append("The exported window also contains connection-loss activity, but monitoring-client disconnect cycles must be excluded before counting affected USER sessions.")
    if not counts["hs256_failure"]:
        conclusion_parts.append("The selected logs do not contain enough direct evidence to assign a root cause; inspect per-pod metrics, scrape health, Kubernetes Events and previous-container logs.")

    summary = {
        "source_file": src.name,
        "namespace": args.namespace,
        "file_time_range": {
            "first": first_ts.isoformat() if first_ts else None,
            "last": last_ts.isoformat() if last_ts else None,
        },
        "incident_filter": {
            "incident_time": args.incident_time,
            "window_minutes_each_side": args.window_minutes if incident else None,
            "parsed_lines": parsed_lines,
            "selected_lines": selected_lines,
        },
        "dashboard_observation": graph_statement,
        "counts": dict(counts),
        "derived": {
            "mqtt_opened": opened,
            "mqtt_established": established,
            "mqtt_opened_not_established": non_established,
            "mqtt_lost": lost,
            "authentication_failure_log_lines": auth_fail_signals,
        },
        "dashboard_to_log_correlation": correlation,
        "http_statuses": dict(http_status),
        "top_endpoints": endpoints.most_common(20),
        "top_problem_clients": problem_clients.most_common(20),
        "monitor_clients": monitor_clients.most_common(20),
        "clearblade_node_references": dict(nodes),
        "pod_references": dict(pods),
        "per_minute_utc": {k: dict(v) for k, v in sorted(per_minute.items())},
        "findings": sorted(findings, key=lambda x: x["priority"]),
        "conclusion": " ".join(conclusion_parts),
        "limitations": [
            "Opened minus established is a log-event comparison, not a direct active-session calculation.",
            "Repeated errors can produce multiple lines for one connection attempt.",
            "A Grafana series can drop because of real disconnections or because a scrape target/label series disappeared.",
        ],
    }

    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    with (out / "evidence.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["line", "timestamp", "minute_utc", "signals", "client_id", "message"])
        writer.writeheader()
        writer.writerows(evidence)
    with (out / "timeline.csv").open("w", newline="", encoding="utf-8") as fh:
        fields = ["minute_utc"] + sorted(SIGNALS)
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for minute, values in sorted(per_minute.items()):
            row = {"minute_utc": minute}
            row.update(values)
            writer.writerow(row)

    finding_rows = "".join(
        "<tr>"
        f"<td>{f['priority']}</td>"
        f"<td>{html.escape(f['finding'])}</td>"
        f"<td>{html.escape(f['confidence']['level'])}</td>"
        f"<td>{html.escape(str(f['evidence']))}</td>"
        f"<td>{html.escape(f['interpretation'])}</td>"
        f"<td>{html.escape(f['action'])}</td>"
        "</tr>" for f in summary["findings"]
    )
    count_rows = "".join(f"<tr><td>{html.escape(k)}</td><td>{v}</td></tr>" for k, v in counts.most_common())
    report = f"""<!doctype html><html><head><meta charset='utf-8'><title>ClearBlade MQTT Connection RCA</title>
<style>body{{font-family:Arial,sans-serif;margin:32px;color:#17202a}}h1,h2{{color:#145da0}}table{{border-collapse:collapse;width:100%;margin:12px 0 28px}}th,td{{border:1px solid #cbd5df;padding:8px;text-align:left;vertical-align:top}}th{{background:#eaf3fb}}.summary{{background:#eef7ee;border-left:5px solid #2e7d32;padding:14px}}.warn{{background:#fff4ce;border-left:5px solid #c99700;padding:14px}}code{{background:#f3f4f6;padding:2px 4px}}</style></head><body>
<h1>ClearBlade MQTT Connection RCA</h1>
<p><b>Source:</b> {html.escape(src.name)}<br><b>Namespace:</b> {html.escape(args.namespace or 'not supplied')}<br><b>Incident:</b> {html.escape(args.incident_time or 'whole file')}<br><b>Selected lines:</b> {selected_lines}</p>
<div class='summary'><b>Conclusion:</b> {html.escape(summary['conclusion'])}</div>
<p>{html.escape(graph_statement)}</p>
<div class='warn'><b>Interpretation guardrail:</b> A failed MQTT CONNECT explains why a client cannot become active, but does not alone prove what terminated an already active session. A missing Prometheus target can also reduce a sum.</div>
<h2>Ranked Findings</h2><table><tr><th>Priority</th><th>Finding</th><th>Confidence</th><th>Evidence</th><th>Interpretation</th><th>Action</th></tr>{finding_rows}</table>
<h2>Signal Counts</h2><table><tr><th>Signal</th><th>Count</th></tr>{count_rows}</table>
<h2>Derived MQTT Comparison</h2><pre>{html.escape(json.dumps(summary['derived'], indent=2))}</pre>
<h2>Dashboard-to-Log Correlation</h2><pre>{html.escape(json.dumps(correlation, indent=2))}</pre>
<p>Evidence output redacts JWT-style tokens, authorization headers and email addresses unless <code>--no-redact</code> is used.</p></body></html>"""
    (out / "report.html").write_text(report, encoding="utf-8")

    print(json.dumps({
        "report": str(out / "report.html"),
        "summary": str(out / "summary.json"),
        "evidence": str(out / "evidence.csv"),
        "timeline": str(out / "timeline.csv"),
        "conclusion": summary["conclusion"],
    }, indent=2))


if __name__ == "__main__":
    main()
