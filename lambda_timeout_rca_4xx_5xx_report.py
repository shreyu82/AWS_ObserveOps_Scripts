#!/usr/bin/env python3
"""
Lambda Timeout RCA HTML Report Generator

Fixes included:
- Windows timezone fallback for Asia/Kolkata/IST
- Logs-only mode when Lambda configuration is not found
- Safe CloudWatch Logs Insights query execution
- Fixed Logs Insights memory query syntax
- HTML report with findings, X-Factor probable causes, and action items

Examples:
  python lambda_timeout_rca_report.py --function-name RheemConnectDeviceWrapperStaging --region us-east-1 --hours 2 --output rheemconnectdevicewrapperstaging_timeout_rca_2h.html
  python lambda_timeout_rca_report.py --profile econet --function-name RheemConnectDeviceWrapperStaging --region us-east-1 --hours 24 --output rheemconnectdevicewrapperstaging_timeout_rca_24h.html
  python lambda_timeout_rca_report.py --function-name RheemConnectDeviceWrapperStaging --region us-east-1 --start-time "2026-08-18 10:00" --end-time "2026-08-18 12:00" --timezone Asia/Kolkata
"""

import argparse
import boto3
import botocore
import datetime
import html
import json
import re
import sys
import time

try:
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
except Exception:
    ZoneInfo = None
    ZoneInfoNotFoundError = Exception


DEFAULT_FUNCTION_NAME = "RheemConnectDeviceWrapperStaging"
DEFAULT_REGION = "us-east-1"
DEFAULT_TZ = "Asia/Kolkata"


def get_timezone(tz_name):
    if ZoneInfo is None:
        if tz_name in ["Asia/Kolkata", "Asia/Calcutta", "IST"]:
            return datetime.timezone(datetime.timedelta(hours=5, minutes=30), name="IST")
        return datetime.timezone.utc
    try:
        return ZoneInfo(tz_name)
    except ZoneInfoNotFoundError:
        if tz_name in ["Asia/Kolkata", "Asia/Calcutta", "IST"]:
            return datetime.timezone(datetime.timedelta(hours=5, minutes=30), name="IST")
        raise


def parse_args():
    parser = argparse.ArgumentParser(description="Generate AWS Lambda timeout RCA report in HTML format.")
    parser.add_argument("--function-name", default=DEFAULT_FUNCTION_NAME, help="Lambda function name")
    parser.add_argument("--region", default=DEFAULT_REGION, help="AWS region")
    parser.add_argument("--profile", default=None, help="AWS CLI profile name")
    parser.add_argument("--hours", type=float, default=1, help="Lookback hours. Ignored if start-time and end-time are provided")
    parser.add_argument("--start-time", default=None, help='Start time, example: "2026-08-18 10:00"')
    parser.add_argument("--end-time", default=None, help='End time, example: "2026-08-18 12:00"')
    parser.add_argument("--timezone", default=DEFAULT_TZ, help="Timezone for input and report display")
    parser.add_argument("--output", default=None, help="Output HTML file")
    parser.add_argument("--max-request-ids", type=int, default=10, help="Max request IDs for full log extraction")
    parser.add_argument("--query-timeout-seconds", type=int, default=180, help="Max wait time per Logs Insights query")
    return parser.parse_args()


def create_session(profile=None, region=None):
    if profile:
        return boto3.Session(profile_name=profile, region_name=region)
    return boto3.Session(region_name=region)


def parse_local_datetime(value, tz_name):
    tz = get_timezone(tz_name)
    formats = ["%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%d-%m-%Y %H:%M:%S", "%d-%m-%Y %H:%M"]
    for fmt in formats:
        try:
            return datetime.datetime.strptime(value, fmt).replace(tzinfo=tz)
        except ValueError:
            continue
    raise ValueError(f"Invalid datetime format: {value}. Use 'YYYY-MM-DD HH:MM'")


def get_time_window(args):
    tz = get_timezone(args.timezone)
    if args.start_time and args.end_time:
        start_dt = parse_local_datetime(args.start_time, args.timezone)
        end_dt = parse_local_datetime(args.end_time, args.timezone)
    else:
        end_dt = datetime.datetime.now(tz)
        start_dt = end_dt - datetime.timedelta(hours=args.hours)
    if end_dt <= start_dt:
        raise ValueError("end-time must be greater than start-time")
    return start_dt, end_dt, int(start_dt.timestamp()), int(end_dt.timestamp())


def epoch_ms_to_local_string(epoch_ms, tz_name):
    try:
        dt = datetime.datetime.fromtimestamp(int(epoch_ms) / 1000, get_timezone(tz_name))
        return dt.strftime("%Y-%m-%d %H:%M:%S %Z")
    except Exception:
        return str(epoch_ms)


def safe_float(value, default=0):
    try:
        if value is None or value == "":
            return default
        return float(str(value).replace(",", "").strip())
    except Exception:
        return default


def html_escape(value):
    if value is None:
        return ""
    return html.escape(str(value))


def result_rows_to_dicts(results):
    rows = []
    for row in results:
        item = {}
        for field in row:
            item[field.get("field", "")] = field.get("value", "")
        rows.append(item)
    return rows


def describe_log_group_exists(logs_client, log_group):
    try:
        response = logs_client.describe_log_groups(logGroupNamePrefix=log_group, limit=20)
        for group in response.get("logGroups", []):
            if group.get("logGroupName") == log_group:
                return True, group
        return False, {"Status": "Exact log group not found", "SearchedPrefix": log_group}
    except Exception as e:
        return False, {"Error": str(e)}


def run_logs_insights_query(logs_client, log_group, query_string, start_epoch, end_epoch, timeout_seconds=180, sleep_seconds=2):
    try:
        response = logs_client.start_query(
            logGroupName=log_group,
            startTime=start_epoch,
            endTime=end_epoch,
            queryString=query_string
        )
        query_id = response["queryId"]
        started_at = time.time()
        while True:
            result = logs_client.get_query_results(queryId=query_id)
            status = result.get("status")
            if status in ["Complete", "Failed", "Cancelled", "Timeout", "Unknown"]:
                return {
                    "query_id": query_id,
                    "status": status,
                    "statistics": result.get("statistics", {}),
                    "results": result_rows_to_dicts(result.get("results", [])),
                    "error": None
                }
            if time.time() - started_at > timeout_seconds:
                try:
                    logs_client.stop_query(queryId=query_id)
                except Exception:
                    pass
                return {"query_id": query_id, "status": "ClientTimeout", "statistics": {}, "results": [], "error": "Query exceeded client timeout"}
            time.sleep(sleep_seconds)
    except botocore.exceptions.ClientError as e:
        msg = str(e)
        print(f"[WARN] Logs Insights query failed: {msg}")
        return {"query_id": None, "status": "QueryFailed", "statistics": {}, "results": [], "error": msg}
    except Exception as e:
        msg = str(e)
        print(f"[WARN] Unexpected query failure: {msg}")
        return {"query_id": None, "status": "QueryFailed", "statistics": {}, "results": [], "error": msg}


def get_lambda_config(lambda_client, function_name):
    try:
        return lambda_client.get_function_configuration(FunctionName=function_name)
    except Exception as e:
        return {"Error": str(e)}


def get_cloudwatch_lambda_metrics(cw_client, function_name, start_dt, end_dt):
    metric_names = ["Invocations", "Errors", "Duration", "Throttles", "ConcurrentExecutions"]
    metrics = {}
    for metric_name in metric_names:
        try:
            response = cw_client.get_metric_statistics(
                Namespace="AWS/Lambda",
                MetricName=metric_name,
                Dimensions=[{"Name": "FunctionName", "Value": function_name}],
                StartTime=start_dt.astimezone(datetime.timezone.utc),
                EndTime=end_dt.astimezone(datetime.timezone.utc),
                Period=300,
                Statistics=["Average", "Maximum", "Sum"]
            )
            datapoints = response.get("Datapoints", [])
            if not datapoints:
                metrics[metric_name] = {"sum": 0, "avg": 0, "max": 0, "datapoints": 0}
                continue
            sums = [safe_float(x.get("Sum"), 0) for x in datapoints]
            avgs = [safe_float(x.get("Average"), 0) for x in datapoints]
            maxs = [safe_float(x.get("Maximum"), 0) for x in datapoints]
            metrics[metric_name] = {
                "sum": round(sum(sums), 2),
                "avg": round(sum(avgs) / len(avgs), 2) if avgs else 0,
                "max": round(max(maxs), 2) if maxs else 0,
                "datapoints": len(datapoints)
            }
        except Exception as e:
            metrics[metric_name] = {"error": str(e)}
    return metrics


def build_queries(request_ids=None):
    timeout_events_query = """
fields @timestamp, @requestId, @message, @logStream
| filter @message like /Status: timeout/ or @message like /Task timed out/
| sort @timestamp desc
| limit 100
""".strip()

    memory_usage_query = """
filter @type = "REPORT"
| stats count(*) as invocations,
    avg(@duration) as avgDurationMs,
    max(@duration) as maxDurationMs,
    pct(@duration, 90) as p90DurationMs,
    pct(@duration, 95) as p95DurationMs,
    pct(@duration, 99) as p99DurationMs,
    avg(@maxMemoryUsed) as avgMemoryUsedMB,
    max(@maxMemoryUsed) as maxMemoryUsedMB
  by bin(5m) as timeWindow
| sort timeWindow desc
""".strip()

    top_slow_invocations_query = """
filter @type = "REPORT"
| fields @timestamp, @requestId, @duration, @billedDuration, @maxMemoryUsed, @message
| sort @duration desc
| limit 50
""".strip()

    error_timeout_query = """
fields @timestamp, @requestId, @message, @logStream
| filter @message like /error/i
   or @message like /exception/i
   or @message like /timeout/i
   or @message like /Status: timeout/
   or @message like /Task timed out/
| sort @timestamp desc
| limit 200
""".strip()

    cold_start_query = """
filter @type = "REPORT"
| fields @timestamp, @requestId, @duration, @initDuration, @maxMemoryUsed
| filter ispresent(@initDuration)
| sort @initDuration desc
| limit 50
""".strip()

    downstream_keywords_query = """
fields @timestamp, @requestId, @message, @logStream
| filter @message like /START/
   or @message like /END/
   or @message like /REPORT/
   or @message like /api/i
   or @message like /http/i
   or @message like /https/i
   or @message like /dynamodb/i
   or @message like /s3/i
   or @message like /secret/i
   or @message like /secretsmanager/i
   or @message like /rds/i
   or @message like /database/i
   or @message like /mongo/i
   or @message like /redis/i
   or @message like /connection/i
   or @message like /timed out/i
   or @message like /ETIMEDOUT/
   or @message like /ECONNRESET/
   or @message like /ECONNREFUSED/
| sort @timestamp desc
| limit 300
""".strip()

    full_logs_query = None
    if request_ids:
        filters = []
        for rid in request_ids:
            safe_rid = str(rid).replace('"', '\\"')
            filters.append(f'@requestId = "{safe_rid}"')
        full_logs_query = f"""
fields @timestamp, @requestId, @message, @logStream
| filter {' or '.join(filters)}
| sort @timestamp asc
| limit 1000
""".strip()

    return {
        "timeout_events": timeout_events_query,
        "memory_usage": memory_usage_query,
        "top_slow_invocations": top_slow_invocations_query,
        "error_timeout": error_timeout_query,
        "cold_start": cold_start_query,
        "downstream_keywords": downstream_keywords_query,
        "full_logs": full_logs_query
    }


def unique_request_ids(timeout_rows, max_request_ids):
    request_ids = []
    for row in timeout_rows:
        rid = row.get("@requestId") or row.get("requestId")
        if rid and rid not in request_ids:
            request_ids.append(rid)
    return request_ids[:max_request_ids]


def extract_summary_stats(query_results, lambda_config):
    summary = {
        "timeout_count": 0,
        "max_duration_ms": 0,
        "p90_duration_ms": 0,
        "p95_duration_ms": 0,
        "p99_duration_ms": 0,
        "max_memory_used_mb": 0,
        "avg_memory_used_mb": 0,
        "max_init_duration_ms": 0,
        "error_event_count": 0,
        "slow_invocation_count": 0,
        "duration_threshold_percent": 0,
        "memory_threshold_percent": 0
    }
    timeout_rows = query_results.get("timeout_events", {}).get("results", [])
    memory_rows = query_results.get("memory_usage", {}).get("results", [])
    slow_rows = query_results.get("top_slow_invocations", {}).get("results", [])
    error_rows = query_results.get("error_timeout", {}).get("results", [])
    cold_rows = query_results.get("cold_start", {}).get("results", [])

    summary["timeout_count"] = len(timeout_rows)
    summary["error_event_count"] = len(error_rows)
    summary["slow_invocation_count"] = len(slow_rows)

    for row in memory_rows:
        summary["max_duration_ms"] = max(summary["max_duration_ms"], safe_float(row.get("maxDurationMs"), 0))
        summary["p90_duration_ms"] = max(summary["p90_duration_ms"], safe_float(row.get("p90DurationMs"), 0))
        summary["p95_duration_ms"] = max(summary["p95_duration_ms"], safe_float(row.get("p95DurationMs"), 0))
        summary["p99_duration_ms"] = max(summary["p99_duration_ms"], safe_float(row.get("p99DurationMs"), 0))
        summary["max_memory_used_mb"] = max(summary["max_memory_used_mb"], safe_float(row.get("maxMemoryUsedMB"), 0))
        summary["avg_memory_used_mb"] = max(summary["avg_memory_used_mb"], safe_float(row.get("avgMemoryUsedMB"), 0))

    for row in slow_rows:
        summary["max_duration_ms"] = max(summary["max_duration_ms"], safe_float(row.get("@duration"), 0))
        summary["max_memory_used_mb"] = max(summary["max_memory_used_mb"], safe_float(row.get("@maxMemoryUsed"), 0))

    for row in cold_rows:
        summary["max_init_duration_ms"] = max(summary["max_init_duration_ms"], safe_float(row.get("@initDuration"), 0))

    timeout_sec = safe_float(lambda_config.get("Timeout"), 0)
    memory_mb = safe_float(lambda_config.get("MemorySize"), 0)
    if timeout_sec > 0:
        summary["duration_threshold_percent"] = round((summary["max_duration_ms"] / (timeout_sec * 1000)) * 100, 2)
    if memory_mb > 0:
        summary["memory_threshold_percent"] = round((summary["max_memory_used_mb"] / memory_mb) * 100, 2)
    return summary


def generate_findings(summary, lambda_config, metrics, log_group_exists):
    findings = []
    x_factors = []
    action_items = []

    if not log_group_exists:
        findings.append("CloudWatch log group was not confirmed. Validate account, region, function name, and log group.")
        x_factors.append("Possible wrong AWS account/profile, wrong region, function renamed/deleted, or log group does not exist.")
        action_items.append("Run: aws sts get-caller-identity and aws logs describe-log-groups to confirm account and log group.")

    if lambda_config.get("ConfigFetchWarning"):
        findings.append(lambda_config.get("ConfigFetchWarning"))
        x_factors.append("Lambda configuration unavailable, so timeout and memory threshold comparison may be limited.")
        action_items.append("Validate exact function name, account, region and AWS profile.")

    if summary["timeout_count"] > 0:
        findings.append(f"Timeout events detected: {summary['timeout_count']} invocation(s) matched Status: timeout or Task timed out.")
        action_items.append("Review full logs for timed-out request IDs and identify last successful application log before timeout.")
    else:
        findings.append("No direct timeout pattern found in logs for the selected time window.")
        x_factors.append("Alert may be based on duration nearing timeout, not actual timeout, or alert time is outside selected window.")
        action_items.append("Run report for 24 hours or exact alert time window.")

    if summary["duration_threshold_percent"] >= 90:
        findings.append(f"Execution duration reached {summary['duration_threshold_percent']}% of configured timeout.")
        x_factors.append("High risk: Lambda duration is close to timeout limit.")
        action_items.append("Check downstream latency and optimize code. Temporarily increase timeout only for investigation.")
    elif summary["duration_threshold_percent"] >= 70:
        findings.append(f"Execution duration reached {summary['duration_threshold_percent']}% of configured timeout.")
        x_factors.append("Moderate duration risk: limited buffer before timeout.")

    if summary["memory_threshold_percent"] >= 85:
        findings.append(f"Memory usage reached {summary['memory_threshold_percent']}% of configured memory.")
        x_factors.append("Memory/CPU constraint possible. Increasing memory can improve CPU/network performance.")
        action_items.append("Test memory increase and compare p95/p99 duration before and after.")
    elif summary["memory_threshold_percent"] >= 70:
        findings.append(f"Memory usage reached {summary['memory_threshold_percent']}% of configured memory.")
        x_factors.append("Memory pressure possible during peak invocations.")

    if summary["max_init_duration_ms"] >= 1000:
        findings.append(f"Cold start/init duration observed. Max init duration: {round(summary['max_init_duration_ms'], 2)} ms.")
        x_factors.append("Cold start impact possible due to large package, VPC initialization, heavy imports, or connection setup.")
        action_items.append("Move reusable clients outside handler and consider provisioned concurrency if required.")

    if summary["error_event_count"] > 0:
        findings.append(f"Error/exception/timeout related log events found: {summary['error_event_count']}.")
        x_factors.append("Application or downstream dependency issue may be contributing to slow execution.")
        action_items.append("Review error pattern section and correlate with request IDs.")

    vpc_config = lambda_config.get("VpcConfig", {}) if isinstance(lambda_config, dict) else {}
    if isinstance(vpc_config, dict) and (vpc_config.get("SubnetIds") or vpc_config.get("SecurityGroupIds")):
        findings.append(f"Lambda is VPC attached. Subnets: {len(vpc_config.get('SubnetIds', []))}, Security Groups: {len(vpc_config.get('SecurityGroupIds', []))}.")
        x_factors.append("VPC networking issues possible: NAT, route table, security group, NACL, DNS, or endpoint latency.")
        action_items.append("Validate NAT route, SG outbound rules, NACL, DNS, VPC endpoints, and target reachability.")

    throttles = safe_float(metrics.get("Throttles", {}).get("sum", 0), 0)
    errors = safe_float(metrics.get("Errors", {}).get("sum", 0), 0)
    if errors > 0:
        findings.append(f"CloudWatch Errors metric shows {errors} error(s) in selected period.")
    if throttles > 0:
        findings.append(f"CloudWatch Throttles metric shows {throttles} throttle event(s).")
        x_factors.append("Concurrency throttling may be causing retries/delay.")
        action_items.append("Check reserved concurrency, account concurrency quota, and upstream retry behavior.")

    if not x_factors:
        x_factors.append("No single strong X-Factor identified from available logs. Review downstream calls and deployment changes.")
    if not action_items:
        action_items.append("Continue monitoring. Enable Lambda Insights/X-Ray if issue repeats.")
    return findings, x_factors, action_items


def render_table(rows, columns, tz_name=None, max_rows=100):
    if not rows:
        return "<p class='muted'>No records found.</p>"
    out = ["<div class='table-wrap'><table><thead><tr>"]
    for col in columns:
        out.append(f"<th>{html_escape(col)}</th>")
    out.append("</tr></thead><tbody>")
    for row in rows[:max_rows]:
        out.append("<tr>")
        for col in columns:
            value = row.get(col, "")
            if col == "@timestamp" and str(value).isdigit() and tz_name:
                value = epoch_ms_to_local_string(value, tz_name)
            out.append(f"<td>{html_escape(value)}</td>")
        out.append("</tr>")
    out.append("</tbody></table></div>")
    if len(rows) > max_rows:
        out.append(f"<p class='muted'>Showing first {max_rows} of {len(rows)} records.</p>")
    return "\n".join(out)


def render_kv_table(data):
    if not data:
        return "<p class='muted'>No data available.</p>"
    out = ["<div class='table-wrap'><table><thead><tr><th>Key</th><th>Value</th></tr></thead><tbody>"]
    for key, value in data.items():
        if isinstance(value, (dict, list)):
            rendered_value = json.dumps(value, indent=2, default=str)
        else:
            rendered_value = value
        out.append(f"<tr><td>{html_escape(key)}</td><td><pre>{html_escape(rendered_value)}</pre></td></tr>")
    out.append("</tbody></table></div>")
    return "\n".join(out)


def badge(text, severity):
    return f"<span class='badge {severity}'>{html_escape(text)}</span>"


def generate_html_report(function_name, region, log_group, log_group_exists, log_group_info, start_dt, end_dt, tz_name, lambda_config, metrics, query_results, summary, findings, x_factors, action_items):
    generated_at = datetime.datetime.now(get_timezone(tz_name)).strftime("%Y-%m-%d %H:%M:%S %Z")
    if summary["timeout_count"] > 0:
        overall_status = badge("Timeout Detected", "critical")
    elif summary["duration_threshold_percent"] >= 90:
        overall_status = badge("High Duration Risk", "warning")
    elif not log_group_exists:
        overall_status = badge("Log Group Not Confirmed", "warning")
    else:
        overall_status = badge("No Timeout Pattern Found", "ok")

    timeout_rows = query_results.get("timeout_events", {}).get("results", [])
    memory_rows = query_results.get("memory_usage", {}).get("results", [])
    slow_rows = query_results.get("top_slow_invocations", {}).get("results", [])
    error_rows = query_results.get("error_timeout", {}).get("results", [])
    cold_rows = query_results.get("cold_start", {}).get("results", [])
    downstream_rows = query_results.get("downstream_keywords", {}).get("results", [])
    full_logs_rows = query_results.get("full_logs", {}).get("results", [])

    config_view = {
        "FunctionName": lambda_config.get("FunctionName"),
        "Runtime": lambda_config.get("Runtime"),
        "Handler": lambda_config.get("Handler"),
        "Role": lambda_config.get("Role"),
        "TimeoutSeconds": lambda_config.get("Timeout"),
        "MemorySizeMB": lambda_config.get("MemorySize"),
        "LastModified": lambda_config.get("LastModified"),
        "TracingConfig": lambda_config.get("TracingConfig"),
        "VpcConfig": lambda_config.get("VpcConfig"),
        "ConfigFetchWarning": lambda_config.get("ConfigFetchWarning", "")
    }

    query_status_html = ""
    for name, data in query_results.items():
        if not data:
            continue
        query_status_html += f"<span class='query-status'>{html_escape(name)}: {html_escape(data.get('status'))}</span>"
        if data.get("error"):
            query_status_html += f"<div class='query-error'><b>{html_escape(name)} error:</b> {html_escape(data.get('error'))}</div>"

    css = """
    body { font-family: Arial, Helvetica, sans-serif; margin:0; background:#f5f7fb; color:#202124; }
    .container { max-width:1400px; margin:0 auto; padding:24px; }
    .header { background:linear-gradient(135deg,#1f4e79,#0b6aa2); color:white; padding:24px; border-radius:16px; margin-bottom:20px; box-shadow:0 4px 12px rgba(0,0,0,.15); }
    .header h1 { margin:0 0 8px 0; font-size:28px; }
    .header p { margin:4px 0; font-size:14px; }
    .grid { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:16px; margin-bottom:20px; }
    .card { background:white; padding:18px; border-radius:14px; box-shadow:0 2px 8px rgba(0,0,0,.08); border:1px solid #e6e9ef; }
    .card h3 { margin:0 0 8px 0; font-size:14px; color:#5f6368; }
    .card .value { font-size:24px; font-weight:bold; }
    .section { background:white; padding:20px; border-radius:14px; margin-bottom:20px; box-shadow:0 2px 8px rgba(0,0,0,.08); border:1px solid #e6e9ef; }
    .section h2 { margin-top:0; color:#1f4e79; border-bottom:2px solid #e6e9ef; padding-bottom:8px; }
    .badge { display:inline-block; padding:6px 10px; border-radius:999px; font-size:13px; font-weight:bold; }
    .critical { background:#fdecea; color:#b3261e; border:1px solid #f6b8b2; }
    .warning { background:#fff4e5; color:#b06000; border:1px solid #ffd699; }
    .ok { background:#e6f4ea; color:#137333; border:1px solid #a8dab5; }
    .muted { color:#6b7280; font-size:13px; }
    ul { line-height:1.6; }
    .table-wrap { overflow-x:auto; border:1px solid #e6e9ef; border-radius:10px; }
    table { width:100%; border-collapse:collapse; font-size:13px; }
    th { background:#f1f5f9; text-align:left; padding:10px; border-bottom:1px solid #e6e9ef; white-space:nowrap; }
    td { padding:9px 10px; border-bottom:1px solid #eef2f7; vertical-align:top; }
    tr:hover { background:#fafafa; }
    pre { white-space:pre-wrap; word-break:break-word; margin:0; font-family:Consolas,Monaco,monospace; font-size:12px; }
    .query-status { display:inline-block; margin:3px; padding:4px 8px; background:#eef2ff; color:#3730a3; border-radius:8px; font-size:12px; }
    .query-error { margin:8px 0; padding:10px; background:#fff4e5; border:1px solid #ffd699; color:#7c2d12; border-radius:8px; font-size:12px; word-break:break-word; }
    .footer { text-align:center; color:#6b7280; padding:20px; font-size:12px; }
    """

    html_doc = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>Lambda Timeout RCA Report - {html_escape(function_name)}</title>
<style>{css}</style>
</head>
<body>
<div class="container">
<div class="header">
<h1>Lambda Timeout RCA Report</h1>
<p><b>Function:</b> {html_escape(function_name)}</p>
<p><b>Region:</b> {html_escape(region)}</p>
<p><b>Log Group:</b> {html_escape(log_group)}</p>
<p><b>Log Group Confirmed:</b> {html_escape(log_group_exists)}</p>
<p><b>Time Window:</b> {html_escape(start_dt.strftime('%Y-%m-%d %H:%M:%S %Z'))} to {html_escape(end_dt.strftime('%Y-%m-%d %H:%M:%S %Z'))}</p>
<p><b>Generated At:</b> {html_escape(generated_at)}</p>
<p><b>Status:</b> {overall_status}</p>
</div>

<div class="grid">
<div class="card"><h3>Timeout Events</h3><div class="value">{html_escape(summary['timeout_count'])}</div></div>
<div class="card"><h3>Max Duration</h3><div class="value">{html_escape(round(summary['max_duration_ms'], 2))} ms</div></div>
<div class="card"><h3>Max Memory Used</h3><div class="value">{html_escape(round(summary['max_memory_used_mb'], 2))} MB</div></div>
<div class="card"><h3>Max Init Duration</h3><div class="value">{html_escape(round(summary['max_init_duration_ms'], 2))} ms</div></div>
</div>

<div class="section"><h2>Executive Summary</h2><ul>
<li><b>Configured Timeout:</b> {html_escape(lambda_config.get('Timeout'))} seconds</li>
<li><b>Configured Memory:</b> {html_escape(lambda_config.get('MemorySize'))} MB</li>
<li><b>Duration Threshold Used:</b> {html_escape(summary['duration_threshold_percent'])}% of configured timeout</li>
<li><b>Memory Threshold Used:</b> {html_escape(summary['memory_threshold_percent'])}% of configured memory</li>
<li><b>Error/Exception/Timeout Log Events:</b> {html_escape(summary['error_event_count'])}</li>
</ul></div>

<div class="section"><h2>Findings</h2><ul>{''.join(f'<li>{html_escape(x)}</li>' for x in findings)}</ul></div>
<div class="section"><h2>X-Factor Probable Causes</h2><ul>{''.join(f'<li>{html_escape(x)}</li>' for x in x_factors)}</ul></div>
<div class="section"><h2>Recommended Action Items</h2><ul>{''.join(f'<li>{html_escape(x)}</li>' for x in action_items)}</ul></div>
<div class="section"><h2>CloudWatch Lambda Metrics</h2>{render_kv_table(metrics)}</div>
<div class="section"><h2>Lambda Configuration</h2>{render_kv_table(config_view)}</div>
<div class="section"><h2>Log Group Information</h2>{render_kv_table(log_group_info)}</div>
<div class="section"><h2>CloudWatch Logs Insights Query Status</h2>{query_status_html}</div>
<div class="section"><h2>Timeout Events</h2>{render_table(timeout_rows, ['@timestamp', '@requestId', '@message', '@logStream'], tz_name, 100)}</div>
<div class="section"><h2>Full Logs for Timed-Out Request IDs</h2><p class="muted">This section helps identify last successful application log before timeout.</p>{render_table(full_logs_rows, ['@timestamp', '@requestId', '@message', '@logStream'], tz_name, 1000)}</div>
<div class="section"><h2>Memory Usage and Duration Trend</h2>{render_table(memory_rows, ['timeWindow', 'invocations', 'avgDurationMs', 'maxDurationMs', 'p90DurationMs', 'p95DurationMs', 'p99DurationMs', 'avgMemoryUsedMB', 'maxMemoryUsedMB'], tz_name, 200)}</div>
<div class="section"><h2>Top Slow Invocations</h2>{render_table(slow_rows, ['@timestamp', '@requestId', '@duration', '@billedDuration', '@maxMemoryUsed', '@message'], tz_name, 50)}</div>
<div class="section"><h2>Error Plus Timeout Events</h2>{render_table(error_rows, ['@timestamp', '@requestId', '@message', '@logStream'], tz_name, 200)}</div>
<div class="section"><h2>Cold Start / Init Duration</h2>{render_table(cold_rows, ['@timestamp', '@requestId', '@duration', '@initDuration', '@maxMemoryUsed'], tz_name, 50)}</div>
<div class="section"><h2>Application / Downstream / Database / AWS Service Related Logs</h2><p class="muted">Filtered using START, END, REPORT, API, HTTP, DynamoDB, S3, Secrets Manager, RDS, database, connection, timeout, ECONNRESET, ECONNREFUSED.</p>{render_table(downstream_rows, ['@timestamp', '@requestId', '@message', '@logStream'], tz_name, 300)}</div>
<div class="section"><h2>RCA Notes</h2><p>If direct timeout pattern is not found, Datadog alert may be based on duration nearing the configured timeout, or selected time window may not include alert period.</p><p>If Lambda configuration is unavailable, validate account, profile, region and exact function name. If log group exists but Lambda is missing, function may have been renamed or deleted while old logs still exist.</p></div>
<div class="footer">Report generated by Lambda Timeout RCA Automation Script.</div>
</div>
</body>
</html>"""
    return html_doc


def main():
    args = parse_args()
    function_name = args.function_name
    region = args.region
    log_group = f"/aws/lambda/{function_name}"
    output_file = args.output or f"{re.sub(r'[^A-Za-z0-9_.-]+', '_', function_name)}_lambda_timeout_rca.html"

    try:
        start_dt, end_dt, start_epoch, end_epoch = get_time_window(args)
    except Exception as e:
        print(f"[ERROR] Invalid time window: {e}")
        sys.exit(1)

    print("=" * 90)
    print("Lambda Timeout RCA Report Generator")
    print("=" * 90)
    print(f"Function Name : {function_name}")
    print(f"Region        : {region}")
    print(f"Log Group     : {log_group}")
    print(f"Start Time    : {start_dt.strftime('%Y-%m-%d %H:%M:%S %Z')}")
    print(f"End Time      : {end_dt.strftime('%Y-%m-%d %H:%M:%S %Z')}")
    print(f"Output        : {output_file}")
    print("=" * 90)

    try:
        session = create_session(profile=args.profile, region=region)
        logs_client = session.client("logs", region_name=region)
        lambda_client = session.client("lambda", region_name=region)
        cw_client = session.client("cloudwatch", region_name=region)
    except Exception as e:
        print(f"[ERROR] Failed to create AWS session/client: {e}")
        sys.exit(1)

    print("[INFO] Checking CloudWatch log group...")
    log_group_exists, log_group_info = describe_log_group_exists(logs_client, log_group)
    if log_group_exists:
        print(f"[INFO] Log group found: {log_group}")
    else:
        print(f"[WARN] Log group not confirmed: {log_group}")

    print("[INFO] Fetching Lambda configuration...")
    lambda_config = get_lambda_config(lambda_client, function_name)
    if lambda_config.get("Error"):
        print(f"[WARN] Unable to fetch Lambda configuration: {lambda_config.get('Error')}")
        print("[WARN] Continuing in logs-only mode.")
        lambda_config = {
            "FunctionName": function_name,
            "Runtime": "Unavailable",
            "Handler": "Unavailable",
            "Role": "Unavailable",
            "Timeout": 0,
            "MemorySize": 0,
            "LastModified": "Unavailable",
            "TracingConfig": {},
            "VpcConfig": {},
            "ConfigFetchWarning": "Lambda function configuration not found. Please validate AWS account, region, profile, and exact function name."
        }

    print("[INFO] Fetching CloudWatch Lambda metrics...")
    metrics = get_cloudwatch_lambda_metrics(cw_client, function_name, start_dt, end_dt)

    query_results = {}
    queries = build_queries()
    query_order = ["timeout_events", "memory_usage", "top_slow_invocations", "error_timeout", "cold_start", "downstream_keywords"]
    for query_name in query_order:
        print(f"[INFO] Running Logs Insights query: {query_name}")
        query_results[query_name] = run_logs_insights_query(
            logs_client=logs_client,
            log_group=log_group,
            query_string=queries[query_name],
            start_epoch=start_epoch,
            end_epoch=end_epoch,
            timeout_seconds=args.query_timeout_seconds
        )
        print(f"[INFO] Query {query_name} status: {query_results[query_name].get('status')}, rows: {len(query_results[query_name].get('results', []))}")

    timeout_rows = query_results.get("timeout_events", {}).get("results", [])
    request_ids = unique_request_ids(timeout_rows, args.max_request_ids)
    if request_ids:
        print(f"[INFO] Found timed-out request IDs: {', '.join(request_ids)}")
        queries = build_queries(request_ids=request_ids)
        print("[INFO] Running Logs Insights query: full_logs")
        query_results["full_logs"] = run_logs_insights_query(
            logs_client=logs_client,
            log_group=log_group,
            query_string=queries["full_logs"],
            start_epoch=start_epoch,
            end_epoch=end_epoch,
            timeout_seconds=args.query_timeout_seconds
        )
        print(f"[INFO] Query full_logs status: {query_results['full_logs'].get('status')}, rows: {len(query_results['full_logs'].get('results', []))}")
    else:
        print("[INFO] No timeout request IDs found. Skipping full_logs query.")
        query_results["full_logs"] = {"query_id": None, "status": "Skipped", "statistics": {}, "results": [], "error": None}

    print("[INFO] Analyzing findings...")
    summary = extract_summary_stats(query_results, lambda_config)
    findings, x_factors, action_items = generate_findings(summary, lambda_config, metrics, log_group_exists)

    print("[INFO] Generating HTML report...")
    html_report = generate_html_report(
        function_name=function_name,
        region=region,
        log_group=log_group,
        log_group_exists=log_group_exists,
        log_group_info=log_group_info,
        start_dt=start_dt,
        end_dt=end_dt,
        tz_name=args.timezone,
        lambda_config=lambda_config,
        metrics=metrics,
        query_results=query_results,
        summary=summary,
        findings=findings,
        x_factors=x_factors,
        action_items=action_items
    )

    with open(output_file, "w", encoding="utf-8") as f:
        f.write(html_report)

    print("=" * 90)
    print("[SUCCESS] HTML RCA report generated.")
    print(f"Report File: {output_file}")
    print("=" * 90)
    print("\nQuick Findings:")
    for item in findings:
        print(f" - {item}")
    print("\nX-Factor:")
    for item in x_factors:
        print(f" - {item}")
    print("\nRecommended Action Items:")
    for item in action_items:
        print(f" - {item}")


if __name__ == "__main__":
    main()
