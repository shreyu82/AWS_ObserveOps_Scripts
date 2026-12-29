#!/usr/bin/env python3
"""
DemandResponse Endpoint Traffic, IP and Error Investigator.

Outputs:
- Detailed CSV
- Source-IP summary CSV
- JSON report
- HTML report

Example:
    python demandresponse_4xx_ip_rca.py --region us-east-1 --hours 24
"""

from __future__ import annotations

import argparse
import csv
import html
import json
import os
import re
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

import boto3
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

DEFAULT_REGION = "us-east-2"
DEFAULT_API_NAME = "demandresponse"
DEFAULT_STAGE_NAME = "production"
DEFAULT_RESOURCE_PATH = "/auth/token,/partnerEquipmentData"
DEFAULT_LAMBDA_LOG_GROUP = "/aws/lambda/demandresponse"
DEFAULT_LAMBDA_LOG_STREAM = "2026/08/17/[2410]5ca3b68b58ea4ae188bae94fdead1bd6"
IST = timezone(timedelta(hours=5, minutes=30))

IP_REGEX = re.compile(
    r"(?<![\d.])"
    r"((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})"
    r"(?![\d.])"
)
STATUS_REGEXES = [
    re.compile(
        r'''(?ix)["']?(?:status|statusCode|status_code|responseStatus)["']?'''
        r'''\s*[:=]\s*["']?([1-5]\d{2})'''
    ),
    re.compile(r"(?i)\bstatus(?:\s+code)?\s*[:=]?\s*([1-5]\d{2})\b"),
]
REQUEST_ID_REGEXES = [
    re.compile(
        r'''(?ix)["']?(?:requestId|request_id|extendedRequestId|awsRequestId)["']?'''
        r'''\s*[:=]\s*["']?([A-Za-z0-9._:/-]+)'''
    ),
    re.compile(r"(?i)\brequest\s+id\s*[:=]\s*([A-Za-z0-9._:/-]+)"),
]
METHOD_REGEX = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\b", re.I)


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Investigate API Gateway 4XX requests and source IPs."
    )
    parser.add_argument("--region", default=DEFAULT_REGION)
    parser.add_argument("--profile", default=None)
    parser.add_argument("--api-name", default=DEFAULT_API_NAME)
    parser.add_argument("--stage", default=DEFAULT_STAGE_NAME)
    parser.add_argument("--resource-path", default=DEFAULT_RESOURCE_PATH)
    parser.add_argument("--hours", type=int, default=None, help="Fallback relative range in hours.")
    parser.add_argument("--start", default=None, help="IST start: YYYY-MM-DD HH:MM or ISO-8601.")
    parser.add_argument("--end", default=None, help="IST end: YYYY-MM-DD HH:MM or ISO-8601.")
    parser.add_argument(
        "--no-prompt",
        action="store_true",
        help="Do not ask for dates interactively; use --start/--end or --hours.",
    )
    parser.add_argument(
        "--lambda-log-group",
        default=DEFAULT_LAMBDA_LOG_GROUP,
        help="Explicit Lambda log group. If omitted, script auto-discovers it from API Gateway integration.",
    )
    parser.add_argument(
        "--lambda-log-stream",
        default=DEFAULT_LAMBDA_LOG_STREAM,
        help="Explicit Lambda log stream. If omitted, script auto-discovers matching log streams in the function log group.",
    )
    parser.add_argument(
        "--lambda-function-name",
        default=None,
        help="Optional Lambda function name override. If omitted, it is auto-discovered from API Gateway integration.",
    )
    parser.add_argument(
        "--access-log-group",
        default=None,
        help="Optional API Gateway access-log group override.",
    )
    parser.add_argument("--output-prefix", default="demandresponse_4xx_ip_rca")
    parser.add_argument("--query-timeout", type=int, default=180)
    parser.add_argument(
        "--search-regions",
        default="us-east-1,us-east-2",
        help="Comma-separated regions used to find the automatically detected IP in EC2/EIP.",
    )
    parser.add_argument(
        "--correlation-window",
        type=int,
        default=5,
        help="Timestamp correlation window in seconds. Default: 5.",
    )
    parser.add_argument(
        "--alert-threshold",
        type=int,
        default=400,
        help="Reference 4XX alert threshold shown in the RCA. Default: 400.",
    )
    parser.add_argument(
        "--output-dir",
        default=".",
        help="Directory for reports. Default: current directory.",
    )
    return parser.parse_args()


def create_session(region: str, profile: Optional[str]) -> boto3.Session:
    if profile:
        return boto3.Session(profile_name=profile, region_name=region)
    return boto3.Session(region_name=region)


def recursive_find(value: Any, wanted_keys: Tuple[str, ...]) -> Optional[Any]:
    wanted = {key.lower() for key in wanted_keys}
    if isinstance(value, dict):
        for key, child in value.items():
            if str(key).lower() in wanted and child not in (None, ""):
                return child
        for child in value.values():
            found = recursive_find(child, wanted_keys)
            if found not in (None, ""):
                return found
    elif isinstance(value, list):
        for child in value:
            found = recursive_find(child, wanted_keys)
            if found not in (None, ""):
                return found
    return None


def try_parse_json(message: str) -> Optional[Any]:
    text = message.strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    start = text.find("{")
    end = text.rfind("}")
    if start >= 0 and end > start:
        try:
            return json.loads(text[start : end + 1])
        except json.JSONDecodeError:
            return None
    return None


def normalize_path(value: Any) -> str:
    if value is None:
        return ""
    path = str(value).strip().lower()
    if path and not path.startswith("/"):
        path = "/" + path
    return path.rstrip("/") or "/"


def safe_filename(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", value)


def extract_source_ip(message: str, parsed: Optional[Any]) -> str:
    if parsed is not None:
        value = recursive_find(
            parsed,
            (
                "sourceIp",
                "source_ip",
                "clientIp",
                "client_ip",
                "remoteIp",
                "remote_ip",
                "x-forwarded-for",
                "x_forwarded_for",
                "ip",
            ),
        )
        if value:
            candidate = str(value).split(",")[0].strip()
            if IP_REGEX.fullmatch(candidate):
                return candidate
    match = IP_REGEX.search(message)
    return match.group(1) if match else ""


def extract_status(message: str, parsed: Optional[Any]) -> str:
    if parsed is not None:
        value = recursive_find(
            parsed,
            ("status", "statusCode", "status_code", "responseStatus"),
        )
        if value is not None:
            match = re.search(r"\b([1-5]\d{2})\b", str(value))
            if match:
                return match.group(1)
    for regex in STATUS_REGEXES:
        match = regex.search(message)
        if match:
            return match.group(1)
    return ""


def extract_request_id(message: str, parsed: Optional[Any]) -> str:
    if parsed is not None:
        value = recursive_find(
            parsed,
            (
                "requestId",
                "request_id",
                "extendedRequestId",
                "extended_request_id",
                "awsRequestId",
                "aws_request_id",
            ),
        )
        if value:
            return str(value)
    for regex in REQUEST_ID_REGEXES:
        match = regex.search(message)
        if match:
            return match.group(1)
    return ""


def extract_http_method(message: str, parsed: Optional[Any]) -> str:
    if parsed is not None:
        value = recursive_find(parsed, ("httpMethod", "http_method", "method"))
        if value:
            return str(value).upper()
    match = METHOD_REGEX.search(message)
    return match.group(1).upper() if match else ""


def extract_resource_path(message: str, parsed: Optional[Any]) -> str:
    if parsed is not None:
        value = recursive_find(
            parsed,
            ("resourcePath", "resource_path", "path", "rawPath", "raw_path"),
        )
        if value:
            return str(value)
    match = re.search(
        r'''(?i)(/(?:auth/token|partnerequipmentdata)(?:/[^\s?"']*)?)''',
        message,
    )
    return match.group(1) if match else ""


def extract_error(message: str, parsed: Optional[Any]) -> str:
    if parsed is not None:
        value = recursive_find(
            parsed,
            (
                "error",
                "errorMessage",
                "error_message",
                "exception",
                "integrationError",
                "integration_error",
                "responseMessage",
            ),
        )
        if value:
            return str(value)[:1000]
    keywords = (
        "error",
        "exception",
        "unauthorized",
        "forbidden",
        "invalid",
        "denied",
        "timeout",
        "bad request",
        "not found",
        "validation",
        "malformed",
    )
    if any(word in message.lower() for word in keywords):
        return message.replace("\n", " ").strip()[:1000]
    return ""


def parse_log_record(
    source: str,
    timestamp: str,
    log_group: str,
    log_stream: str,
    message: str,
) -> Dict[str, str]:
    parsed = try_parse_json(message)
    return {
        "source": source,
        "timestamp_utc": timestamp,
        "source_ip": extract_source_ip(message, parsed),
        "status": extract_status(message, parsed),
        "http_method": extract_http_method(message, parsed),
        "resource_path": extract_resource_path(message, parsed),
        "request_id": extract_request_id(message, parsed),
        "error": extract_error(message, parsed),
        "log_group": log_group,
        "log_stream": log_stream,
        "message": message.replace("\x00", "").strip(),
    }


def find_rest_api(client: Any, api_name: str) -> Optional[Dict[str, Any]]:
    position = None
    while True:
        params: Dict[str, Any] = {"limit": 500}
        if position:
            params["position"] = position
        response = client.get_rest_apis(**params)
        for api in response.get("items", []):
            if api.get("name", "").lower() == api_name.lower():
                return api
        position = response.get("position")
        if not position:
            return None


def get_stage_details(client: Any, api_id: str, stage_name: str) -> Optional[Dict[str, Any]]:
    try:
        return client.get_stage(restApiId=api_id, stageName=stage_name)
    except ClientError as error:
        print(f"WARNING: Unable to retrieve stage {stage_name}: {error}")
        return None


def access_log_arn_to_name(arn: str) -> str:
    marker = ":log-group:"
    value = arn.split(marker, 1)[1] if marker in arn else arn
    return value[:-2] if value.endswith(":*") else value


def locate_execution_log_group(
    logs_client: Any,
    rest_api_id: str,
    stage_name: str,
) -> Optional[str]:
    group_name = f"API-Gateway-Execution-Logs_{rest_api_id}/{stage_name}"
    try:
        response = logs_client.describe_log_groups(
            logGroupNamePrefix=group_name,
            limit=50,
        )
        for group in response.get("logGroups", []):
            if group.get("logGroupName") == group_name:
                return group_name
    except ClientError as error:
        print(f"WARNING: Unable to inspect execution log group: {error}")
    return None


def list_rest_api_resources(client: Any, api_id: str) -> List[Dict[str, Any]]:
    resources: List[Dict[str, Any]] = []
    position = None
    while True:
        params: Dict[str, Any] = {"limit": 500}
        if position:
            params["position"] = position
        response = client.get_resources(restApiId=api_id, **params)
        items = response.get("items", [])
        resources.extend(items)
        position = response.get("position")
        if not position:
            return resources


def parse_lambda_function_name_from_uri(uri: str) -> str:
    if not uri:
        return ""
    patterns = [
        r"arn:aws[a-zA-Z-]*:lambda:[^:]+:[0-9]+:function:([^:/]+)",
        r"arn:aws[a-zA-Z-]*:lambda:[^:]+:[0-9]+:function:([^\s]+)",
        r"function:([^/]+)",
        r"/functions/([^/]+)",
    ]
    for pattern in patterns:
        match = re.search(pattern, uri)
        if match:
            value = match.group(1).strip()
            return value.replace(":$LATEST", "").replace(":live", "")
    return ""


def discover_lambda_integrations_for_api(
    apigateway_client: Any,
    lambda_client: Any,
    api_id: str,
    stage_name: str,
    resource_path: str,
) -> List[Dict[str, Any]]:
    resources = list_rest_api_resources(apigateway_client, api_id)
    expected_paths = [normalize_path(item) for item in resource_path.split(",") if item.strip()]
    matches: List[Dict[str, Any]] = []
    for resource in resources:
        resource_id = resource.get("id", "")
        path = resource.get("path", "")
        if expected_paths and path:
            normalized = normalize_path(path)
            if not any(expected in normalized or normalized in expected for expected in expected_paths):
                if not any(expected in path.lower() for expected in (item.lower() for item in expected_paths)):
                    continue
        methods = resource.get("resourceMethods") or {}
        for method_name, method_details in methods.items():
            integration = (method_details or {}).get("methodIntegration") or {}
            uri = integration.get("uri") or ""
            if not uri or "lambda" not in uri.lower():
                continue
            function_name = parse_lambda_function_name_from_uri(uri)
            if not function_name:
                continue
            function_arn = ""
            try:
                function_response = lambda_client.get_function(FunctionName=function_name)
                function_arn = function_response.get("Configuration", {}).get("FunctionArn", "")
            except ClientError as error:
                print(f"WARNING: Unable to resolve Lambda function {function_name}: {error}")
                function_arn = ""
            matches.append(
                {
                    "api_id": api_id,
                    "stage": stage_name,
                    "resource_id": resource_id,
                    "resource_path": path,
                    "http_method": str(method_name).upper(),
                    "integration_type": str(integration.get("type", "")).upper(),
                    "integration_uri": uri,
                    "function_name": function_name,
                    "function_arn": function_arn,
                    "log_group": f"/aws/lambda/{function_name}",
                    "match_reason": "auto_discovered_from_api_gateway_integration",
                }
            )
    unique: Dict[str, Dict[str, Any]] = {}
    for item in matches:
        key = item["function_name"] or item["resource_path"] or item["integration_uri"]
        unique.setdefault(key, item)
    return list(unique.values())


def fetch_lambda_log_group_events(
    logs_client: Any,
    log_group: str,
    start_ms: int,
    end_ms: int,
    limit: int = 10000,
) -> List[Dict[str, str]]:
    records: List[Dict[str, str]] = []
    next_token = None
    while True:
        params: Dict[str, Any] = {
            "logGroupName": log_group,
            "startTime": start_ms,
            "endTime": end_ms,
            "interleaved": True,
            "limit": 10000,
        }
        if next_token:
            params["nextToken"] = next_token
        response = logs_client.filter_log_events(**params)
        for event in response.get("events", []):
            timestamp = datetime.fromtimestamp(
                event.get("timestamp", 0) / 1000,
                tz=timezone.utc,
            ).isoformat()
            records.append(
                parse_log_record(
                    "lambda_function",
                    timestamp,
                    log_group,
                    event.get("logStreamName", ""),
                    event.get("message", ""),
                )
            )
            if len(records) >= limit:
                return records
        new_token = response.get("nextToken")
        if not new_token or new_token == next_token:
            break
        next_token = new_token
    return records


def search_lambda_errors_for_group(
    logs_client: Any,
    log_group: str,
    start_seconds: int,
    end_seconds: int,
    timeout_seconds: int,
    extra_terms: Optional[List[str]] = None,
) -> List[Dict[str, str]]:
    terms = extra_terms or [
        "ERROR",
        "Task timed out",
        "Invoke Error",
        "Traceback",
        "Runtime.Unhandled",
        "out of memory",
        "timeout",
        "Task timed out after",
        "statusCode.*5",
    ]
    items = " | ".join(f"@message like /(?i){re.escape(term)}/" for term in terms)
    query = (
        "fields @timestamp, @message, @logStream\n"
        f"| filter {items}\n"
        "| sort @timestamp desc\n"
        "| limit 10000"
    )
    rows = run_logs_insights_query(
        logs_client,
        log_group,
        query,
        start_seconds,
        end_seconds,
        timeout_seconds,
    )
    return [
        parse_log_record(
            "lambda_error_search",
            row.get("@timestamp", ""),
            log_group,
            row.get("@logStream", ""),
            row.get("@message", ""),
        )
        for row in rows
    ]


def run_logs_insights_query(
    logs_client: Any,
    log_group: str,
    query_string: str,
    start_seconds: int,
    end_seconds: int,
    timeout_seconds: int,
) -> List[Dict[str, str]]:
    response = logs_client.start_query(
        logGroupName=log_group,
        startTime=start_seconds,
        endTime=end_seconds,
        queryString=query_string,
        limit=10000,
    )
    query_id = response["queryId"]
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        result = logs_client.get_query_results(queryId=query_id)
        status = result.get("status", "Unknown")
        if status == "Complete":
            return [
                {item["field"]: item.get("value", "") for item in row}
                for row in result.get("results", [])
            ]
        if status in {"Failed", "Cancelled", "Timeout", "Unknown"}:
            raise RuntimeError(f"Logs Insights query status: {status}")
        time.sleep(2)
    try:
        logs_client.stop_query(queryId=query_id)
    except ClientError:
        pass
    raise TimeoutError(f"Logs Insights query exceeded {timeout_seconds} seconds")


def search_log_group(
    logs_client: Any,
    log_group: str,
    resource_path: str,
    start_seconds: int,
    end_seconds: int,
    timeout_seconds: int,
    source: str,
) -> List[Dict[str, str]]:
    endpoint_paths = [item.strip() for item in resource_path.split(",") if item.strip()]
    if not endpoint_paths:
        endpoint_paths = ["/auth/token", "/partnerEquipmentData"]
    filters = []
    for endpoint in endpoint_paths:
        escaped_endpoint = endpoint.replace("/", r"\/")
        filters.append(f"@message like /(?i){escaped_endpoint}/")
    query = (
        "fields @timestamp, @message, @logStream\n"
        "| filter " + " or ".join(filters) + "\n"
        "| sort @timestamp desc\n"
        "| limit 10000"
    )
    rows = run_logs_insights_query(
        logs_client,
        log_group,
        query,
        start_seconds,
        end_seconds,
        timeout_seconds,
    )
    return [
        parse_log_record(
            source,
            row.get("@timestamp", ""),
            log_group,
            row.get("@logStream", ""),
            row.get("@message", ""),
        )
        for row in rows
    ]


def lambda_log_stream_exists(logs_client: Any, group: str, stream: str) -> bool:
    try:
        response = logs_client.describe_log_streams(
            logGroupName=group,
            logStreamNamePrefix=stream,
            limit=50,
        )
        return any(
            item.get("logStreamName") == stream
            for item in response.get("logStreams", [])
        )
    except ClientError as error:
        print(f"WARNING: Unable to inspect Lambda log stream: {error}")
        return False


def fetch_lambda_log_stream(
    logs_client: Any,
    log_group: str,
    log_stream: str,
    start_ms: int,
    end_ms: int,
) -> List[Dict[str, str]]:
    if not lambda_log_stream_exists(logs_client, log_group, log_stream):
        print(f"WARNING: Lambda log stream was not found: {log_stream}")
        return []
    records: List[Dict[str, str]] = []
    next_token = None
    while True:
        params: Dict[str, Any] = {
            "logGroupName": log_group,
            "logStreamNames": [log_stream],
            "startTime": start_ms,
            "endTime": end_ms,
            "interleaved": True,
            "limit": 10000,
        }
        if next_token:
            params["nextToken"] = next_token
        response = logs_client.filter_log_events(**params)
        for event in response.get("events", []):
            timestamp = datetime.fromtimestamp(
                event.get("timestamp", 0) / 1000,
                tz=timezone.utc,
            ).isoformat()
            records.append(
                parse_log_record(
                    "lambda",
                    timestamp,
                    log_group,
                    log_stream,
                    event.get("message", ""),
                )
            )
        new_token = response.get("nextToken")
        if not new_token or new_token == next_token:
            break
        next_token = new_token
    return records


def filter_matching_records(
    records: List[Dict[str, str]],
    resource_path: str,
) -> List[Dict[str, str]]:
    expected_paths = [normalize_path(item) for item in resource_path.split(",") if item.strip()]
    output: List[Dict[str, str]] = []
    for record in records:
        status = record.get("status", "")
        record_path = normalize_path(record.get("resource_path", ""))
        message = record.get("message", "").lower()
        path_matches = any(
            expected in record_path or expected in message
            for expected in expected_paths
        )
        is_4xx = status.isdigit() and 400 <= int(status) <= 499
        record["path_matched"] = str(path_matches)
        record["is_4xx"] = str(is_4xx)
        if path_matches:
            output.append(record)
    return output


def build_ip_summary(records: List[Dict[str, str]]) -> List[Dict[str, Any]]:
    data: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {
            "total_requests": 0,
            "4xx_requests": 0,
            "statuses": Counter(),
            "methods": Counter(),
            "paths": Counter(),
            "request_ids": set(),
            "first_seen_utc": "",
            "last_seen_utc": "",
        }
    )
    for record in records:
        source_ip = record.get("source_ip") or "IP_NOT_LOGGED"
        item = data[source_ip]
        item["total_requests"] += 1
        status = record.get("status", "")
        if status:
            item["statuses"][status] += 1
            if status.isdigit() and 400 <= int(status) <= 499:
                item["4xx_requests"] += 1
        method = record.get("http_method", "")
        if method:
            item["methods"][method] += 1
        path = record.get("resource_path", "")
        if path:
            item["paths"][path] += 1
        request_id = record.get("request_id", "")
        if request_id:
            item["request_ids"].add(request_id)
        timestamp = record.get("timestamp_utc", "")
        if timestamp:
            if not item["first_seen_utc"] or timestamp < item["first_seen_utc"]:
                item["first_seen_utc"] = timestamp
            if not item["last_seen_utc"] or timestamp > item["last_seen_utc"]:
                item["last_seen_utc"] = timestamp
    summary: List[Dict[str, Any]] = []
    for source_ip, item in data.items():
        summary.append(
            {
                "source_ip": source_ip,
                "total_requests": item["total_requests"],
                "4xx_requests": item["4xx_requests"],
                "statuses": ", ".join(
                    f"{key}:{value}" for key, value in item["statuses"].most_common()
                ),
                "methods": ", ".join(
                    f"{key}:{value}" for key, value in item["methods"].most_common()
                ),
                "paths": ", ".join(
                    f"{key}:{value}" for key, value in item["paths"].most_common(10)
                ),
                "unique_request_ids": len(item["request_ids"]),
                "first_seen_utc": item["first_seen_utc"],
                "last_seen_utc": item["last_seen_utc"],
            }
        )
    return sorted(
        summary,
        key=lambda row: (row["4xx_requests"], row["total_requests"]),
        reverse=True,
    )


def write_csv_file(
    filename: str,
    rows: List[Dict[str, Any]],
    fieldnames: List[str],
) -> None:
    with open(filename, "w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def html_table(rows: List[Dict[str, Any]], columns: List[str]) -> str:
    if not rows:
        return "<p>No matching records found.</p>"
    header = "".join(f"<th>{html.escape(column)}</th>" for column in columns)
    body_rows = []
    for row in rows:
        cells = "".join(
            f"<td>{html.escape(str(row.get(column, '')))}</td>"
            for column in columns
        )
        body_rows.append(f"<tr>{cells}</tr>")
    return (
        "<div class='table-container'><table>"
        f"<thead><tr>{header}</tr></thead>"
        f"<tbody>{''.join(body_rows)}</tbody>"
        "</table></div>"
    )


def identify_top_offending_ip(records: List[Dict[str, str]]) -> Dict[str, Any]:
    statistics: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {
            "total_requests": 0,
            "401_errors": 0,
            "4xx_errors": 0,
            "5xx_errors": 0,
            "auth_token_requests": 0,
            "partner_equipment_requests": 0,
            "first_seen_utc": "",
            "last_seen_utc": "",
        }
    )
    for record in records:
        source_ip = (record.get("source_ip") or "").strip()
        if not source_ip or source_ip == "IP_NOT_LOGGED":
            continue
        item = statistics[source_ip]
        item["total_requests"] += 1
        status = str(record.get("status") or "")
        path = str(record.get("resource_path") or "").lower()
        timestamp = str(record.get("timestamp_utc") or "")
        if status == "401":
            item["401_errors"] += 1
        if status.isdigit() and 400 <= int(status) <= 499:
            item["4xx_errors"] += 1
        if status.isdigit() and 500 <= int(status) <= 599:
            item["5xx_errors"] += 1
        if "/auth/token" in path:
            item["auth_token_requests"] += 1
        if "/partnerequipmentdata" in path:
            item["partner_equipment_requests"] += 1
        if timestamp:
            if not item["first_seen_utc"] or timestamp < item["first_seen_utc"]:
                item["first_seen_utc"] = timestamp
            if not item["last_seen_utc"] or timestamp > item["last_seen_utc"]:
                item["last_seen_utc"] = timestamp
    if not statistics:
        return {
            "source_ip": "",
            "selection_status": "no_source_ip_found",
            "selection_reason": "No valid source IP was present in the selected log records.",
        }
    ranked = sorted(
        statistics.items(),
        key=lambda pair: (
            pair[1]["401_errors"],
            pair[1]["4xx_errors"],
            pair[1]["total_requests"],
        ),
        reverse=True,
    )
    source_ip, details = ranked[0]
    return {
        "source_ip": source_ip,
        "selection_status": "automatically_selected",
        "selection_reason": (
            "Selected automatically by highest 401 count, then highest 4XX count, "
            "then highest total request count."
        ),
        **details,
    }


def find_aws_resources_for_ip(
    session: boto3.Session,
    public_ip: str,
    regions: List[str],
) -> List[Dict[str, Any]]:
    matches: List[Dict[str, Any]] = []
    if not public_ip:
        return matches
    for region in regions:
        try:
            ec2 = session.client("ec2", region_name=region)
            response = ec2.describe_instances(
                Filters=[{"Name": "ip-address", "Values": [public_ip]}]
            )
            for reservation in response.get("Reservations", []):
                for instance in reservation.get("Instances", []):
                    tags = {
                        tag.get("Key", ""): tag.get("Value", "")
                        for tag in instance.get("Tags", [])
                    }
                    matches.append(
                        {
                            "match_type": "EC2 instance",
                            "region": region,
                            "public_ip": instance.get("PublicIpAddress", ""),
                            "private_ip": instance.get("PrivateIpAddress", ""),
                            "instance_id": instance.get("InstanceId", ""),
                            "network_interface_id": "",
                            "state": instance.get("State", {}).get("Name", ""),
                            "name": tags.get("Name", ""),
                            "owner": tags.get("Owner", tags.get("owner", "")),
                            "application": tags.get("Application", tags.get("application", "")),
                        }
                    )
            addresses = ec2.describe_addresses(PublicIps=[public_ip])
            for address in addresses.get("Addresses", []):
                matches.append(
                    {
                        "match_type": "Elastic IP",
                        "region": region,
                        "public_ip": address.get("PublicIp", ""),
                        "private_ip": address.get("PrivateIpAddress", ""),
                        "instance_id": address.get("InstanceId", ""),
                        "network_interface_id": address.get("NetworkInterfaceId", ""),
                        "state": "associated" if address.get("AssociationId") else "unassociated",
                        "name": "",
                        "owner": "",
                        "application": "",
                    }
                )
        except ClientError as error:
            matches.append(
                {
                    "match_type": "Search error",
                    "region": region,
                    "public_ip": public_ip,
                    "private_ip": "",
                    "instance_id": "",
                    "network_interface_id": "",
                    "state": "",
                    "name": "",
                    "owner": "",
                    "application": "",
                    "error": str(error),
                }
            )
    return matches


def search_lambda_errors(
    logs_client: Any,
    log_group: str,
    start_seconds: int,
    end_seconds: int,
    timeout_seconds: int,
) -> List[Dict[str, str]]:
    query = (
        "fields @timestamp, @message, @logStream\\n"
        "| filter @message like /(?i)invalid password/ "
        "or @message like /(?i)Invoke Error/ "
        "or @message like /(?i)statusCode.*401/ "
        "or @message like /(?i)partnerAuth/ "
        "or @message like /(?i)auth_token/ "
        "or @message like /\\/var\\/task\\//\\n"
        "| sort @timestamp desc\\n"
        "| limit 10000"
    )
    rows = run_logs_insights_query(
        logs_client,
        log_group,
        query,
        start_seconds,
        end_seconds,
        timeout_seconds,
    )
    return [
        parse_log_record(
            "lambda_error_search",
            row.get("@timestamp", ""),
            log_group,
            row.get("@logStream", ""),
            row.get("@message", ""),
        )
        for row in rows
    ]


def correlate_lambda_evidence(
    access_records: List[Dict[str, str]],
    lambda_records: List[Dict[str, str]],
    window_seconds: int,
) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    for log in lambda_records:
        log_time = parse_timestamp_utc(log.get("timestamp_utc", ""))
        log_request_id = log.get("request_id", "")
        best: Optional[Dict[str, str]] = None
        best_difference: Optional[float] = None
        method = "not_correlated"
        for access in access_records:
            access_time = parse_timestamp_utc(access.get("timestamp_utc", ""))
            access_request_id = access.get("request_id", "")
            if log_request_id and access_request_id and log_request_id == access_request_id:
                best = access
                best_difference = 0.0
                method = "request_id"
                break
            if log_time and access_time:
                difference = abs((log_time - access_time).total_seconds())
                if difference <= window_seconds and (
                    best_difference is None or difference < best_difference
                ):
                    best = access
                    best_difference = difference
                    method = "timestamp_window"
        results.append(
            {
                "lambda_timestamp": log.get("timestamp_utc", ""),
                "lambda_request_id": log_request_id,
                "source_ip": best.get("source_ip", "") if best else "",
                "endpoint": best.get("resource_path", "") if best else "",
                "api_status": best.get("status", "") if best else "",
                "correlation_method": method,
                "time_difference_seconds": best_difference if best_difference is not None else "",
                "log_stream": log.get("log_stream", ""),
                "error": log.get("error", ""),
                "lambda_message": log.get("message", ""),
            }
        )
    return results


def detect_retry_behavior(records: List[Dict[str, str]], source_ip: str) -> Dict[str, Any]:
    times = sorted(
        timestamp
        for timestamp in (
            parse_timestamp_utc(record.get("timestamp_utc", ""))
            for record in records
            if record.get("source_ip") == source_ip
            and record.get("status") == "401"
            and "/auth/token" in record.get("resource_path", "").lower()
        )
        if timestamp is not None
    )
    intervals = [
        (times[index] - times[index - 1]).total_seconds()
        for index in range(1, len(times))
        if (times[index] - times[index - 1]).total_seconds() >= 0
    ]
    if not intervals:
        return {
            "source_ip": source_ip,
            "sample_count": len(times),
            "pattern": "insufficient_data",
            "average_interval_seconds": "",
            "peak_requests_per_second": 0,
            "finding": "Insufficient timestamped 401 records to assess retry behavior.",
        }
    per_second = Counter(timestamp.strftime("%Y-%m-%d %H:%M:%S") for timestamp in times)
    average = sum(intervals) / len(intervals)
    rapid_percentage = len([value for value in intervals if value <= 1]) / len(intervals) * 100
    if average <= 1 and rapid_percentage >= 70:
        pattern = "strong_rapid_retry_indication"
    elif average <= 5:
        pattern = "rapid_retry_indication"
    else:
        pattern = "inconclusive_or_normal"
    return {
        "source_ip": source_ip,
        "sample_count": len(times),
        "pattern": pattern,
        "average_interval_seconds": round(average, 3),
        "rapid_interval_percentage": round(rapid_percentage, 2),
        "peak_requests_per_second": max(per_second.values()) if per_second else 0,
        "finding": (
            "Observed traffic indicates rapid repeated authentication attempts. "
            "Confirm client retry configuration before declaring that backoff is absent."
        ),
    }


def parse_timestamp_utc(value: str) -> Optional[datetime]:
    if not value:
        return None
    candidate = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
            try:
                parsed = datetime.strptime(candidate, fmt)
                break
            except ValueError:
                parsed = None
        if parsed is None:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=IST)
    return parsed.astimezone(timezone.utc)


def floor_minute(value: datetime) -> datetime:
    return value.replace(second=0, microsecond=0)


def floor_hour(value: datetime) -> datetime:
    return value.replace(minute=0, second=0, microsecond=0)


def compact_error(record: Dict[str, str]) -> str:
    value = (record.get("error") or "").strip()
    if not value:
        status = record.get("status", "")
        value = f"HTTP {status}" if status else "Unknown error"
    value = re.sub(r"\s+", " ", value)
    value = re.sub(r"[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}", "<request-id>", value)
    value = re.sub(r"\b\d{10,}\b", "<number>", value)
    return value[:180]


def build_html_analytics(records: List[Dict[str, str]]) -> Dict[str, Any]:
    minute_counts: Counter = Counter()
    hour_counts: Counter = Counter()
    minute_ip_counts: Dict[str, Counter] = defaultdict(Counter)
    hour_ip_counts: Dict[str, Counter] = defaultdict(Counter)
    ip_counts: Counter = Counter()
    ip_4xx: Counter = Counter()
    status_counts: Counter = Counter()
    error_counts: Counter = Counter()
    method_counts: Counter = Counter()
    timestamps: List[datetime] = []

    for record in records:
        timestamp = parse_timestamp_utc(record.get("timestamp_utc", ""))
        source_ip = record.get("source_ip") or "IP_NOT_LOGGED"
        status = record.get("status") or "UNKNOWN"
        method = record.get("http_method") or "UNKNOWN"
        ip_counts[source_ip] += 1
        method_counts[method] += 1
        status_counts[status] += 1
        if status.isdigit() and 400 <= int(status) <= 499:
            ip_4xx[source_ip] += 1
            error_counts[compact_error(record)] += 1
        if timestamp:
            timestamps.append(timestamp)
            minute_key = floor_minute(timestamp).strftime("%Y-%m-%d %H:%M")
            hour_key = floor_hour(timestamp).strftime("%Y-%m-%d %H:00")
            minute_counts[minute_key] += 1
            hour_counts[hour_key] += 1
            minute_ip_counts[minute_key][source_ip] += 1
            hour_ip_counts[hour_key][source_ip] += 1

    minute_rows: List[Dict[str, Any]] = []
    for bucket, count in sorted(minute_counts.items()):
        top_ip, top_count = minute_ip_counts[bucket].most_common(1)[0]
        minute_rows.append(
            {
                "minute_utc": bucket,
                "requests": count,
                "requests_per_second": round(count / 60, 3),
                "top_ip": top_ip,
                "top_ip_requests": top_count,
            }
        )

    hour_rows: List[Dict[str, Any]] = []
    for bucket, count in sorted(hour_counts.items()):
        top_ip, top_count = hour_ip_counts[bucket].most_common(1)[0]
        hour_rows.append(
            {
                "hour_utc": bucket,
                "requests": count,
                "requests_per_minute": round(count / 60, 2),
                "top_ip": top_ip,
                "top_ip_requests": top_count,
            }
        )

    sorted_minute_counts = sorted(minute_counts.values())
    average_per_minute = (
        sum(sorted_minute_counts) / len(sorted_minute_counts)
        if sorted_minute_counts else 0
    )
    spike_threshold = max(5, average_per_minute * 3)
    spike_rows = [
        row for row in minute_rows if row["requests"] >= spike_threshold
    ]
    spike_rows.sort(key=lambda row: row["requests"], reverse=True)

    ip_rows = []
    total = len(records)
    for ip, count in ip_counts.most_common():
        ip_rows.append(
            {
                "source_ip": ip,
                "requests": count,
                "share_percent": round((count / total * 100) if total else 0, 2),
                "4xx_requests": ip_4xx[ip],
                "4xx_rate_percent": round((ip_4xx[ip] / count * 100) if count else 0, 2),
            }
        )

    error_rows = [
        {"error_pattern": error, "count": count}
        for error, count in error_counts.most_common(25)
    ]
    status_rows = [
        {"status": status, "count": count}
        for status, count in status_counts.most_common()
    ]

    observations: List[Dict[str, str]] = []
    if minute_rows:
        peak_minute = max(minute_rows, key=lambda row: row["requests"])
        observations.append(
            {
                "severity": "high" if peak_minute["requests"] >= spike_threshold else "info",
                "pattern": "Peak one-minute traffic",
                "finding": (
                    f"{peak_minute['requests']} requests during {peak_minute['minute_utc']} UTC; "
                    f"top IP {peak_minute['top_ip']} sent {peak_minute['top_ip_requests']}."
                ),
            }
        )
    if hour_rows:
        peak_hour = max(hour_rows, key=lambda row: row["requests"])
        observations.append(
            {
                "severity": "info",
                "pattern": "Peak hourly traffic",
                "finding": (
                    f"{peak_hour['requests']} requests during {peak_hour['hour_utc']} UTC "
                    f"({peak_hour['requests_per_minute']} requests/minute average)."
                ),
            }
        )
    if ip_rows:
        top_ip = ip_rows[0]
        severity = "high" if top_ip["share_percent"] >= 50 else "medium" if top_ip["share_percent"] >= 25 else "info"
        observations.append(
            {
                "severity": severity,
                "pattern": "Source-IP concentration",
                "finding": (
                    f"{top_ip['source_ip']} generated {top_ip['requests']} requests "
                    f"({top_ip['share_percent']}% of analyzed traffic) with "
                    f"{top_ip['4xx_rate_percent']}% 4XX rate."
                ),
            }
        )
    if spike_rows:
        observations.append(
            {
                "severity": "high",
                "pattern": "Traffic spikes",
                "finding": (
                    f"Detected {len(spike_rows)} one-minute spike bucket(s) at or above "
                    f"{round(spike_threshold, 2)} requests/minute."
                ),
            }
        )
    else:
        observations.append(
            {
                "severity": "info",
                "pattern": "Traffic spikes",
                "finding": "No one-minute bucket exceeded the calculated spike threshold.",
            }
        )
    if error_rows:
        observations.append(
            {
                "severity": "medium",
                "pattern": "Repeated error signature",
                "finding": (
                    f"Most frequent error pattern occurred {error_rows[0]['count']} times: "
                    f"{error_rows[0]['error_pattern']}"
                ),
            }
        )


    return {
        "minute_rows": minute_rows,
        "hour_rows": hour_rows,
        "spike_rows": spike_rows,
        "ip_rows": ip_rows,
        "error_rows": error_rows,
        "status_rows": status_rows,
        "observations": observations,
        "average_per_minute": round(average_per_minute, 2),
        "peak_per_minute": max(minute_counts.values()) if minute_counts else 0,
        "peak_per_hour": max(hour_counts.values()) if hour_counts else 0,
        "unique_ips": len(ip_counts),
        "total_records": total,
        "first_timestamp": min(timestamps).isoformat() if timestamps else "",
        "last_timestamp": max(timestamps).isoformat() if timestamps else "",
    }


def json_for_html(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False).replace("</", "<\\/")


def build_status_ip_rows(records: List[Dict[str, str]], family: str) -> List[Dict[str, Any]]:
    grouped: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {
            "total_errors": 0,
            "statuses": Counter(),
            "endpoints": Counter(),
            "methods": Counter(),
            "first_seen": "",
            "last_seen": "",
        }
    )
    for record in records:
        ip = record.get("source_ip", "")
        status = str(record.get("status", ""))
        if not ip or not status.isdigit():
            continue
        number = int(status)
        matches = (family == "4XX" and 400 <= number <= 499) or (family == "5XX" and 500 <= number <= 599)
        if not matches:
            continue
        item = grouped[ip]
        item["total_errors"] += 1
        item["statuses"][status] += 1
        item["endpoints"][record.get("resource_path", "") or "UNKNOWN"] += 1
        item["methods"][record.get("http_method", "") or "UNKNOWN"] += 1
        timestamp = record.get("timestamp_utc", "")
        if timestamp:
            if not item["first_seen"] or timestamp < item["first_seen"]:
                item["first_seen"] = timestamp
            if not item["last_seen"] or timestamp > item["last_seen"]:
                item["last_seen"] = timestamp
    rows: List[Dict[str, Any]] = []
    for ip, item in grouped.items():
        rows.append(
            {
                "source_ip": ip,
                "error_family": family,
                "total_errors": item["total_errors"],
                "status_breakdown": ", ".join(f"{k}:{v}" for k, v in item["statuses"].most_common()),
                "top_endpoint": item["endpoints"].most_common(1)[0][0] if item["endpoints"] else "",
                "endpoint_breakdown": ", ".join(f"{k}:{v}" for k, v in item["endpoints"].most_common(10)),
                "methods": ", ".join(f"{k}:{v}" for k, v in item["methods"].most_common()),
                "first_seen_ist": utc_to_ist_text(item["first_seen"]),
                "last_seen_ist": utc_to_ist_text(item["last_seen"]),
            }
        )
    return sorted(rows, key=lambda row: row["total_errors"], reverse=True)


def build_recent_hour_rows(records: List[Dict[str, str]], hours: int = 3) -> List[Dict[str, Any]]:
    timestamps = [parse_timestamp_utc(row.get("timestamp_utc", "")) for row in records]
    timestamps = [value for value in timestamps if value is not None]
    if not timestamps:
        return []
    end_time = max(timestamps)
    start_time = end_time - timedelta(hours=hours)
    buckets: Dict[str, Dict[str, Any]] = defaultdict(lambda: {"requests": 0, "4xx": 0, "5xx": 0, "ips": Counter()})
    for record in records:
        timestamp = parse_timestamp_utc(record.get("timestamp_utc", ""))
        if timestamp is None or timestamp < start_time:
            continue
        key = floor_hour(timestamp).astimezone(IST).strftime("%Y-%m-%d %H:00 IST")
        item = buckets[key]
        item["requests"] += 1
        status = str(record.get("status", ""))
        if status.isdigit() and 400 <= int(status) <= 499:
            item["4xx"] += 1
        if status.isdigit() and 500 <= int(status) <= 599:
            item["5xx"] += 1
        item["ips"][record.get("source_ip", "") or "UNKNOWN"] += 1
    rows = []
    for hour, item in sorted(buckets.items()):
        top_ip, top_count = item["ips"].most_common(1)[0] if item["ips"] else ("", 0)
        rows.append({"hour_ist": hour, "total_requests": item["requests"], "4xx": item["4xx"], "5xx": item["5xx"], "top_ip": top_ip, "top_ip_requests": top_count})
    return rows


def build_lambda_timeline(lambda_evidence: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    timeline: List[Dict[str, Any]] = []
    for row in sorted(lambda_evidence, key=lambda item: item.get("lambda_timestamp", "")):
        message = str(row.get("lambda_message", ""))
        lowered = message.lower()
        step = "Lambda log event"
        result = "Observed"
        failure_point = ""
        if "/api/v/1/user/anon" in lowered or "anonymous token" in lowered:
            step = "Step 1 - ClearBlade anonymous-token call"
            result = "SUCCESS indicated" if any(word in lowered for word in ("success", "received", "token")) else "Call observed"
        elif "auth_token" in lowered or "/api/v/4/webhook/execute" in lowered:
            step = "Step 2 - ClearBlade auth_token webhook call"
            result = "Webhook call observed"
        if "invalid password" in lowered:
            step = "Failure - authentication rejected"
            result = "HTTP 401 / invalid password"
        match = re.search(r"(/var/task/[^:\s\"]+:\d+(?::\d+)?)", message)
        if match:
            failure_point = match.group(1)
        timeline.append(
            {
                "timestamp_ist": row.get("lambda_timestamp_ist", ""),
                "step": step,
                "result": result,
                "failure_point": failure_point,
                "request_id": row.get("lambda_request_id", ""),
                "source_ip": row.get("source_ip", ""),
                "message": message,
            }
        )
    return timeline


def write_html_report(
    filename: str,
    metadata: Dict[str, Any],
    summary: List[Dict[str, Any]],
    records: List[Dict[str, str]],
    top_offender: Optional[Dict[str, Any]] = None,
    ownership: Optional[List[Dict[str, Any]]] = None,
    lambda_evidence: Optional[List[Dict[str, Any]]] = None,
    retry_analysis: Optional[Dict[str, Any]] = None,
    access_evidence: Optional[List[Dict[str, Any]]] = None,
    remediation: Optional[List[Dict[str, str]]] = None,
) -> None:
    analytics = build_html_analytics(records)
    fourxx_ip_rows = build_status_ip_rows(records, "4XX")
    fivexx_ip_rows = build_status_ip_rows(records, "5XX")
    recent_hour_rows = build_recent_hour_rows(records, 3)
    top_offender = top_offender or {}
    ownership = ownership or []
    lambda_evidence = lambda_evidence or []
    lambda_timeline = build_lambda_timeline(lambda_evidence)
    retry_analysis = retry_analysis or {}
    access_evidence = access_evidence or []
    remediation = remediation or []
    metadata_rows = [{"setting": key, "value": value} for key, value in metadata.items()]
    summary_columns = [
        "source_ip", "total_requests", "4xx_requests", "statuses", "methods",
        "paths", "unique_request_ids", "first_seen_utc", "last_seen_utc",
    ]
    detail_columns = [
        "source", "timestamp_utc", "source_ip", "status", "http_method",
        "resource_path", "request_id", "error", "log_group", "log_stream", "message",
    ]
    minute_columns = ["minute_utc", "requests", "requests_per_second", "top_ip", "top_ip_requests"]
    hour_columns = ["hour_utc", "requests", "requests_per_minute", "top_ip", "top_ip_requests"]
    ip_columns = ["source_ip", "requests", "share_percent", "4xx_requests", "4xx_rate_percent"]
    spike_columns = ["minute_utc", "requests", "requests_per_second", "top_ip", "top_ip_requests"]
    error_columns = ["error_pattern", "count"]
    observation_columns = ["severity", "pattern", "finding"]

    template = r'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DemandResponse Endpoint Traffic, IP and Error Analysis</title>
<style>
:root{--navy:#152b4f;--blue:#2878d0;--red:#c62828;--amber:#ef8e00;--green:#198754;--bg:#eef3f8;--card:#fff;--muted:#637083}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:#172033;font-family:Segoe UI,Arial,sans-serif}.container{max-width:1800px;margin:auto;padding:22px}.hero{background:linear-gradient(135deg,#10213e,#275d9f);color:#fff;padding:26px;border-radius:16px;box-shadow:0 8px 24px #10213e33}.hero h1{margin:0 0 6px}.hero p{margin:0;opacity:.88}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px;margin:18px 0}.card,section{background:var(--card);border-radius:14px;box-shadow:0 3px 16px #213b5c14}.card{padding:17px}.label{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em}.value{font-size:28px;font-weight:750;margin-top:7px}.sub{font-size:12px;color:var(--muted);margin-top:5px}section{padding:19px;margin:18px 0}section h2{margin:0 0 15px;color:var(--navy)}.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(420px,1fr));gap:18px}.table-container{overflow:auto;max-height:520px;border:1px solid #dae2ec;border-radius:9px}table{width:100%;border-collapse:collapse;font-size:12px}th{position:sticky;top:0;background:var(--navy);color:#fff;text-align:left;z-index:1}th,td{padding:9px;border-bottom:1px solid #e2e8f0;vertical-align:top;overflow-wrap:anywhere}tbody tr:nth-child(even){background:#f8fafc}.chart{height:280px;display:flex;align-items:flex-end;gap:3px;padding:12px 7px 26px;border:1px solid #dae2ec;border-radius:9px;overflow-x:auto;background:linear-gradient(#fff,#f7faff);position:relative}.bar{min-width:8px;background:var(--blue);border-radius:4px 4px 0 0;position:relative}.bar.spike{background:var(--red)}.bar:hover:after{content:attr(data-tip);position:absolute;bottom:calc(100% + 6px);left:0;background:#111827;color:#fff;padding:6px 8px;border-radius:6px;white-space:nowrap;z-index:3;font-size:11px}.legend{font-size:12px;color:var(--muted);margin:8px 0}.dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:4px}.observation{padding:12px;border-left:5px solid var(--blue);background:#f6f9fd;margin:9px 0;border-radius:7px}.observation.high{border-color:var(--red);background:#fff5f5}.observation.medium{border-color:var(--amber);background:#fff9ed}.observation strong{display:block;margin-bottom:4px}.controls{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:12px}.controls input,.controls select{padding:9px 11px;border:1px solid #cbd5e1;border-radius:8px}.warning{padding:13px;border-left:5px solid var(--amber);background:#fff8e8;border-radius:8px}.hidden{display:none}@media(max-width:700px){.container{padding:10px}.grid2{grid-template-columns:1fr}.value{font-size:22px}}
</style>
</head>
<body><div class="container">
<div class="hero"><h1>DemandResponse Endpoint Traffic, IP and Error Analysis</h1><p>Per-minute and per-hour request volume, source IP behavior, spikes and recurring errors. User-entered range and evidence display use IST.</p></div>
<section><h2>1. Understanding the 4XX and 5XX Findings</h2>
<div class="grid2">
<div class="warning"><strong>4XX - Client/request-side responses</strong><br>Requests reached the API but were rejected because of authentication, authorization, validation, resource path, payload, or rate-limit conditions. Examples: 400 Bad Request, 401 Unauthorized, 403 Forbidden, 404 Not Found and 429 Too Many Requests.</div>
<div class="warning"><strong>5XX - Server/integration-side responses</strong><br>Requests reached the API but API Gateway, Lambda, an integration, or a downstream dependency failed while processing them. Examples: 500 Internal Server Error, 502 Bad Gateway, 503 Service Unavailable and 504 Gateway Timeout. The source IP identifies the affected caller; Lambda and integration logs determine the server-side root cause.</div>
</div></section>
<section><h2>2. 4XX Errors by Source IP</h2>__4XX_IP_TABLE__</section>
<section><h2>3. 5XX Errors by Source IP</h2>__5XX_IP_TABLE__</section>
<section><h2>4. Request Volume - Last 3 Hours</h2>__RECENT_HOURS_TABLE__</section>
<section><h2>5. Requests Per Minute and Per Hour</h2><p>The charts and tables below use only API Gateway records containing a valid caller IP.</p></section>
<div class="cards">
<div class="card"><div class="label">Analyzed requests</div><div class="value">__TOTAL__</div><div class="sub">Matching resource records</div></div>
<div class="card"><div class="label">Average requests / minute</div><div class="value">__AVG_MIN__</div><div class="sub">Across active minute buckets</div></div>
<div class="card"><div class="label">Peak requests / minute</div><div class="value">__PEAK_MIN__</div><div class="sub">Highest one-minute bucket</div></div>
<div class="card"><div class="label">Peak requests / hour</div><div class="value">__PEAK_HOUR__</div><div class="sub">Highest hourly bucket</div></div>
<div class="card"><div class="label">Unique source IPs</div><div class="value">__UNIQUE_IPS__</div><div class="sub">Based only on API records containing a valid source IP</div></div>
<div class="card"><div class="label">Detected minute spikes</div><div class="value">__SPIKES__</div><div class="sub">At least 3x average and minimum 5</div></div>
</div>
<section><h2>Automatically Identified Top Offending IP</h2>__TOP_OFFENDER_TABLE__</section>
<section><h2>AWS EC2 / Elastic IP Ownership Search</h2>__OWNERSHIP_TABLE__</section>
<section><h2>Retry and Backoff Observation</h2>__RETRY_TABLE__</section>
<section><h2>Lambda Execution Timeline / Failure Point</h2><p>Generated from matching events fetched from <code>/aws/lambda/demandresponse</code>. Steps are displayed only when evidence is present in the Lambda messages.</p>__LAMBDA_TIMELINE_TABLE__</section>
<section><h2>Access Log Evidence</h2><p>Source IP, method, endpoint and status below are taken only from API Gateway log records containing a real caller IP.</p>__ACCESS_EVIDENCE_TABLE__</section>
<section><h2>Relevant Lambda Error Logs and Correlation</h2><p>Source: CloudWatch Logs in <code>/aws/lambda/demandresponse</code> for the selected IST range (converted internally to UTC for CloudWatch).</p>__LAMBDA_TABLE__</section>
<section><h2>Immediate Actions Required</h2>__REMEDIATION_TABLE__</section>
<section><h2>Observed Patterns and Findings</h2><div id="observations"></div></section>
<div class="grid2">
<section><h2>Requests Per Minute</h2><div class="legend"><span class="dot" style="background:#2878d0"></span>Normal <span class="dot" style="background:#c62828;margin-left:12px"></span>Spike</div><div id="minuteChart" class="chart"></div></section>
<section><h2>Requests Per Hour</h2><div class="legend">Hourly request volume</div><div id="hourChart" class="chart"></div></section>
</div>
<div class="grid2">
<section><h2>Source-IP Analysis</h2>__IP_TABLE__</section>
<section><h2>Recurring Error Patterns</h2>__ERROR_TABLE__</section>
</div>
<div class="grid2">
<section><h2>One-Minute Request Breakdown</h2>__MINUTE_TABLE__</section>
<section><h2>Hourly Request Breakdown</h2>__HOUR_TABLE__</section>
</div>
<section><h2>Detected Traffic Spikes</h2>__SPIKE_TABLE__</section>
<section><h2>Existing Source-IP Summary</h2>__SUMMARY_TABLE__</section>
<section><h2>Detailed Matching Events</h2><div class="controls"><input id="search" type="search" placeholder="Filter by IP, status, error, request ID..."><select id="statusFilter"><option value="">All statuses</option></select></div>__DETAIL_TABLE__</section>
<section><h2>Investigation Settings</h2>__METADATA_TABLE__</section>
<section><div class="warning">Traffic and source-IP findings use API Gateway records that contain a valid caller IP. Lambda logs are analyzed separately for errors, stack traces and correlation; Lambda-only records are not counted as caller-IP traffic.</div></section>
</div>
<script>
const minuteData=__MINUTE_JSON__;
const hourData=__HOUR_JSON__;
const observations=__OBS_JSON__;
function renderBars(id,rows,labelField,valueField,spikes){const root=document.getElementById(id);if(!rows.length){root.innerHTML='<p>No timestamped data.</p>';return;}const max=Math.max(...rows.map(r=>r[valueField]),1);rows.forEach(r=>{const b=document.createElement('div');b.className='bar'+(spikes&&spikes.includes(r[labelField])?' spike':'');b.style.height=Math.max(2,(r[valueField]/max)*235)+'px';b.dataset.tip=r[labelField]+' | '+r[valueField]+' requests | top IP '+r.top_ip;b.title=b.dataset.tip;root.appendChild(b);});}
renderBars('minuteChart',minuteData,'minute_utc','requests',__SPIKE_KEYS__);
renderBars('hourChart',hourData,'hour_utc','requests',[]);
const obsRoot=document.getElementById('observations');observations.forEach(o=>{const d=document.createElement('div');d.className='observation '+o.severity;d.innerHTML='<strong>'+escapeHtml(o.pattern)+'</strong>'+escapeHtml(o.finding);obsRoot.appendChild(d);});
function escapeHtml(v){return String(v).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
const detailTable=document.querySelector('section:nth-last-of-type(3) table');
const search=document.getElementById('search');const statusFilter=document.getElementById('statusFilter');
if(detailTable){const rows=[...detailTable.tBodies[0].rows];const statuses=[...new Set(rows.map(r=>r.cells[3]?.innerText.trim()).filter(Boolean))].sort();statuses.forEach(s=>{const o=document.createElement('option');o.value=s;o.textContent=s;statusFilter.appendChild(o);});function filter(){const q=search.value.toLowerCase();const s=statusFilter.value;rows.forEach(r=>{const okText=!q||r.innerText.toLowerCase().includes(q);const okStatus=!s||r.cells[3]?.innerText.trim()===s;r.classList.toggle('hidden',!(okText&&okStatus));});}search.addEventListener('input',filter);statusFilter.addEventListener('change',filter);}
</script>
</body></html>'''

    replacements = {
        "__4XX_IP_TABLE__": html_table(fourxx_ip_rows, ["source_ip", "total_errors", "status_breakdown", "top_endpoint", "endpoint_breakdown", "methods", "first_seen_ist", "last_seen_ist"]),
        "__5XX_IP_TABLE__": html_table(fivexx_ip_rows, ["source_ip", "total_errors", "status_breakdown", "top_endpoint", "endpoint_breakdown", "methods", "first_seen_ist", "last_seen_ist"]),
        "__RECENT_HOURS_TABLE__": html_table(recent_hour_rows, ["hour_ist", "total_requests", "4xx", "5xx", "top_ip", "top_ip_requests"]),
        "__LAMBDA_TIMELINE_TABLE__": html_table(lambda_timeline, ["timestamp_ist", "step", "result", "failure_point", "request_id", "source_ip", "message"]),
        "__TOTAL__": str(analytics["total_records"]),
        "__AVG_MIN__": str(analytics["average_per_minute"]),
        "__PEAK_MIN__": str(analytics["peak_per_minute"]),
        "__PEAK_HOUR__": str(analytics["peak_per_hour"]),
        "__UNIQUE_IPS__": str(analytics["unique_ips"]),
        "__SPIKES__": str(len(analytics["spike_rows"])),
        "__TOP_OFFENDER_TABLE__": html_table(
            [top_offender] if top_offender else [],
            [
                "source_ip", "selection_status", "selection_reason", "total_requests",
                "401_errors", "4xx_errors", "5xx_errors", "auth_token_requests",
                "partner_equipment_requests", "first_seen_utc", "last_seen_utc",
            ],
        ),
        "__OWNERSHIP_TABLE__": html_table(
            ownership,
            [
                "match_type", "region", "public_ip", "private_ip", "instance_id",
                "network_interface_id", "state", "name", "owner", "application", "error",
            ],
        ),
        "__RETRY_TABLE__": html_table(
            [retry_analysis] if retry_analysis else [],
            [
                "source_ip", "sample_count", "pattern", "average_interval_seconds",
                "rapid_interval_percentage", "peak_requests_per_second", "finding",
            ],
        ),
        "__ACCESS_EVIDENCE_TABLE__": html_table(
            access_evidence,
            ["timestamp_ist", "source_ip", "method", "endpoint", "status", "request_id", "timestamp_utc"],
        ),
        "__REMEDIATION_TABLE__": html_table(
            remediation,
            ["number", "action", "owner", "priority"],
        ),
        "__LAMBDA_TABLE__": html_table(
            lambda_evidence,
            [
                "lambda_timestamp_ist", "lambda_timestamp", "lambda_request_id", "source_ip", "endpoint",
                "api_status", "correlation_method", "time_difference_seconds",
                "log_stream", "error", "lambda_message",
            ],
        ),
        "__IP_TABLE__": html_table(analytics["ip_rows"], ip_columns),
        "__ERROR_TABLE__": html_table(analytics["error_rows"], error_columns),
        "__MINUTE_TABLE__": html_table(analytics["minute_rows"], minute_columns),
        "__HOUR_TABLE__": html_table(analytics["hour_rows"], hour_columns),
        "__SPIKE_TABLE__": html_table(analytics["spike_rows"], spike_columns),
        "__SUMMARY_TABLE__": html_table(summary, summary_columns),
        "__DETAIL_TABLE__": html_table(records, detail_columns),
        "__METADATA_TABLE__": html_table(metadata_rows, ["setting", "value"]),
        "__MINUTE_JSON__": json_for_html(analytics["minute_rows"]),
        "__HOUR_JSON__": json_for_html(analytics["hour_rows"]),
        "__OBS_JSON__": json_for_html(analytics["observations"]),
        "__SPIKE_KEYS__": json_for_html([r["minute_utc"] for r in analytics["spike_rows"]]),
    }
    for marker, value in replacements.items():
        template = template.replace(marker, value)
    with open(filename, "w", encoding="utf-8") as handle:
        handle.write(template)

def parse_utc_input(value: str, label: str) -> datetime:
    candidate = value.strip().replace("Z", "+00:00")
    formats = (
        "%Y-%m-%d %H:%M",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M",
        "%Y-%m-%dT%H:%M:%S",
    )
    parsed: Optional[datetime] = None
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        for fmt in formats:
            try:
                parsed = datetime.strptime(candidate, fmt)
                break
            except ValueError:
                continue
    if parsed is None:
        raise ValueError(
            f"Invalid {label}. Use IST format YYYY-MM-DD HH:MM, for example 2026-08-13 16:22."
        )
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=IST)
    return parsed.astimezone(timezone.utc)


def resolve_time_range(args: argparse.Namespace) -> Tuple[datetime, datetime]:
    start_text = args.start
    end_text = args.end
    if not args.no_prompt and not (start_text and end_text):
        print("\nEnter investigation time range in IST (UTC+05:30).")
        print("Format: YYYY-MM-DD HH:MM  (example: 2026-08-13 16:22)")
        start_text = start_text or input("From date/time IST: ").strip()
        end_text = end_text or input("To date/time IST  : ").strip()
    if start_text and end_text:
        start_time = parse_utc_input(start_text, "start time")
        end_time = parse_utc_input(end_text, "end time")
    else:
        hours = args.hours or 24
        if hours <= 0:
            raise ValueError("--hours must be greater than zero.")
        end_time = datetime.now(timezone.utc)
        start_time = end_time - timedelta(hours=hours)
    if start_time >= end_time:
        raise ValueError("Start time must be earlier than end time.")
    return start_time, end_time


def utc_to_ist_text(value: str) -> str:
    parsed = parse_timestamp_utc(value)
    if parsed is None:
        return value
    return parsed.astimezone(IST).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " IST"


def add_ist_timestamps(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    output: List[Dict[str, Any]] = []
    for record in records:
        updated = dict(record)
        for source_key, target_key in (
            ("timestamp_utc", "timestamp_ist"),
            ("lambda_timestamp", "lambda_timestamp_ist"),
            ("first_seen_utc", "first_seen_ist"),
            ("last_seen_utc", "last_seen_ist"),
        ):
            if updated.get(source_key):
                updated[target_key] = utc_to_ist_text(str(updated[source_key]))
        output.append(updated)
    return output


def valid_ip_records(records: List[Dict[str, str]]) -> List[Dict[str, str]]:
    return [
        record for record in records
        if record.get("source_ip") and record.get("source_ip") != "IP_NOT_LOGGED"
    ]


def build_access_evidence(records: List[Dict[str, str]], limit: int = 100) -> List[Dict[str, Any]]:
    selected = sorted(
        records,
        key=lambda row: row.get("timestamp_utc", ""),
        reverse=True,
    )[:limit]
    return [
        {
            "timestamp_ist": utc_to_ist_text(row.get("timestamp_utc", "")),
            "timestamp_utc": row.get("timestamp_utc", ""),
            "source_ip": row.get("source_ip", ""),
            "method": row.get("http_method", ""),
            "endpoint": row.get("resource_path", ""),
            "status": row.get("status", ""),
            "request_id": row.get("request_id", ""),
        }
        for row in selected
    ]


def build_remediation_rows(
    top_offender: Dict[str, Any],
    ownership: List[Dict[str, Any]],
    retry_analysis: Dict[str, Any],
) -> List[Dict[str, str]]:
    ip = top_offender.get("source_ip") or "automatically detected source IP"
    region = next(
        (row.get("region", "") for row in ownership if row.get("match_type") != "Search error"),
        "AWS account/region identified by the ownership search",
    )
    owner = next(
        (row.get("owner", "") for row in ownership if row.get("owner")),
        "Application/Partner service owner",
    )
    rows = [
        {
            "number": "1",
            "action": f"Identify the service or EC2 resource using {ip} in {region}; validate and correct the stored ClearBlade credential.",
            "owner": owner,
            "priority": "Immediate",
        },
        {
            "number": "2",
            "action": "Verify the affected ClearBlade user's credential status and last password-change time in the ClearBlade administration console.",
            "owner": "ClearBlade administrator",
            "priority": "Immediate",
        },
        {
            "number": "3",
            "action": f"Stop or reduce repeated authentication calls from {ip}; implement exponential backoff, jitter and a circuit breaker after repeated 401 responses.",
            "owner": "Application/Partner service owner",
            "priority": "High",
        },
        {
            "number": "4",
            "action": f"If approved after checking shared-IP impact, apply a temporary AWS WAF rate-based rule or API Gateway throttling for {ip}; define expiry and rollback.",
            "owner": "Cloud/Infrastructure team",
            "priority": "Temporary containment",
        },
        {
            "number": "5",
            "action": "After credential correction, confirm /auth/token success, verify /partnerEquipmentData recovery and monitor 401/4XX volume for recurrence.",
            "owner": "NOC and Application team",
            "priority": "Validation",
        },
    ]
    if retry_analysis.get("pattern") == "insufficient_data":
        rows[2]["action"] += " Current logs are insufficient to prove retry behavior, so validate client configuration directly."
    return rows


def main() -> int:
    args = parse_arguments()
    os.makedirs(args.output_dir, exist_ok=True)
    try:
        start_time, end_time = resolve_time_range(args)
    except ValueError as error:
        print(f"ERROR: {error}")
        return 2
    start_seconds = int(start_time.timestamp())
    end_seconds = int(end_time.timestamp())

    print("=" * 80)
    print("DemandResponse Endpoint Traffic, IP and Error Investigator")
    print("=" * 80)
    print(f"Region        : {args.region}")
    print(f"API name      : {args.api_name}")
    print(f"Stage         : {args.stage}")
    print(f"Resource      : {args.resource_path}")
    print(f"Start IST     : {start_time.astimezone(IST).isoformat()}")
    print(f"End IST       : {end_time.astimezone(IST).isoformat()}")
    print(f"AWS query UTC : {start_time.isoformat()} to {end_time.isoformat()}")

    try:
        session = create_session(args.region, args.profile)
        sts_client = session.client("sts")
        logs_client = session.client("logs")
        apigateway_client = session.client("apigateway")
        identity = sts_client.get_caller_identity()
        print(f"AWS account   : {identity.get('Account')}")
        print(f"Caller ARN    : {identity.get('Arn')}")

        rest_api = find_rest_api(apigateway_client, args.api_name)
        rest_api_id = ""
        access_log_group = args.access_log_group
        execution_log_group = None
        discovered_lambda_functions: List[Dict[str, Any]] = []
        discovered_lambda_log_groups: List[str] = []

        if rest_api:
            rest_api_id = rest_api.get("id", "")
            print(f"REST API ID   : {rest_api_id}")
            stage = get_stage_details(apigateway_client, rest_api_id, args.stage)
            if stage:
                destination_arn = stage.get("accessLogSettings", {}).get(
                    "destinationArn", ""
                )
                if not access_log_group and destination_arn:
                    access_log_group = access_log_arn_to_name(destination_arn)
                execution_log_group = locate_execution_log_group(
                    logs_client, rest_api_id, args.stage
                )
            lambda_client = session.client("lambda")
            discovered_lambda_functions = discover_lambda_integrations_for_api(
                apigateway_client,
                lambda_client,
                rest_api_id,
                args.stage,
                args.resource_path,
            )
            for item in discovered_lambda_functions:
                if item.get("log_group"):
                    discovered_lambda_log_groups.append(item["log_group"])
            if args.lambda_function_name:
                discovered_lambda_functions = [
                    item for item in discovered_lambda_functions if item.get("function_name") == args.lambda_function_name
                ] or discovered_lambda_functions
            if discovered_lambda_functions:
                print("Discovered Lambda integration(s):")
                for item in discovered_lambda_functions:
                    print(
                        f"  - {item.get('function_name')} | {item.get('resource_path')} | "
                        f"{item.get('http_method')} | {item.get('log_group')}"
                    )
                if not args.lambda_log_group or args.lambda_log_group == DEFAULT_LAMBDA_LOG_GROUP:
                    args.lambda_log_group = discovered_lambda_functions[0].get("log_group", args.lambda_log_group)
        else:
            print(f"WARNING: REST API not found: {args.api_name}")

        print(f"Access logs   : {access_log_group or 'Not detected'}")
        print(f"Execution logs: {execution_log_group or 'Not detected'}")
        if discovered_lambda_log_groups:
            print(f"Lambda log groups discovered: {', '.join(discovered_lambda_log_groups)}")

        all_records: List[Dict[str, str]] = []
        api_access_records: List[Dict[str, str]] = []
        api_execution_records: List[Dict[str, str]] = []
        for group, source in (
            (access_log_group, "api_gateway_access"),
            (execution_log_group, "api_gateway_execution"),
        ):
            if not group:
                continue
            try:
                records = search_log_group(
                    logs_client,
                    group,
                    args.resource_path,
                    start_seconds,
                    end_seconds,
                    args.query_timeout,
                    source,
                )
                all_records.extend(records)
                if source == "api_gateway_access":
                    api_access_records.extend(records)
                else:
                    api_execution_records.extend(records)
                print(f"{source}: {len(records)} events")
            except (ClientError, RuntimeError, TimeoutError) as error:
                print(f"WARNING: Query failed for {group}: {error}")

        lambda_records: List[Dict[str, str]] = []
        lambda_error_records: List[Dict[str, str]] = []
        lambda_log_groups_to_scan = []
        if discovered_lambda_log_groups:
            lambda_log_groups_to_scan.extend(discovered_lambda_log_groups)
        if args.lambda_log_group and args.lambda_log_group not in lambda_log_groups_to_scan:
            lambda_log_groups_to_scan.append(args.lambda_log_group)

        for log_group in dict.fromkeys(lambda_log_groups_to_scan):
            if not log_group:
                continue
            try:
                stream_name = args.lambda_log_stream
                if stream_name and stream_name != DEFAULT_LAMBDA_LOG_STREAM:
                    records = fetch_lambda_log_stream(
                        logs_client,
                        log_group,
                        stream_name,
                        start_seconds * 1000,
                        end_seconds * 1000,
                    )
                    lambda_records.extend(records)
                    print(f"lambda stream {stream_name} in {log_group}: {len(records)} events")
                else:
                    start_ms = start_seconds * 1000
                    end_ms = end_seconds * 1000
                    fallback_records = fetch_lambda_log_group_events(
                        logs_client,
                        log_group,
                        start_ms,
                        end_ms,
                        limit=5000,
                    )
                    lambda_records.extend(fallback_records)
                    print(f"lambda group {log_group}: {len(fallback_records)} events")
            except (ClientError, RuntimeError, TimeoutError) as error:
                print(f"WARNING: Lambda log fetch failed for {log_group}: {error}")

        for log_group in dict.fromkeys(lambda_log_groups_to_scan):
            if not log_group:
                continue
            try:
                error_records = search_lambda_errors_for_group(
                    logs_client,
                    log_group,
                    start_seconds,
                    end_seconds,
                    args.query_timeout,
                )
                lambda_error_records.extend(error_records)
                print(f"lambda error search on {log_group}: {len(error_records)} events")
            except (ClientError, RuntimeError, TimeoutError) as error:
                print(f"WARNING: Lambda error query failed for {log_group}: {error}")

        all_records.extend(lambda_records)
        if lambda_error_records:
            all_records.extend(lambda_error_records)

        api_access_matching = filter_matching_records(api_access_records, args.resource_path)
        api_execution_matching = filter_matching_records(api_execution_records, args.resource_path)
        access_with_ip = valid_ip_records(api_access_matching)
        if access_with_ip:
            traffic_records = access_with_ip
            traffic_source_note = "API Gateway access logs with source IP"
        else:
            execution_with_ip = valid_ip_records(api_execution_matching)
            traffic_records = execution_with_ip
            traffic_source_note = "API Gateway execution logs with source IP"
        matching = traffic_records
        top_offender = identify_top_offending_ip(traffic_records)
        detected_ip = top_offender.get("source_ip", "")
        print(f"Automatically detected top offending IP: {detected_ip or 'Not found in API logs'}")
        search_regions = [item.strip() for item in args.search_regions.split(",") if item.strip()]
        ownership = find_aws_resources_for_ip(session, detected_ip, search_regions)
        retry_analysis = detect_retry_behavior(traffic_records, detected_ip)
        lambda_evidence = correlate_lambda_evidence(
            traffic_records,
            lambda_error_records,
            args.correlation_window,
        )
        access_evidence = build_access_evidence(traffic_records)
        lambda_evidence = add_ist_timestamps(lambda_evidence)
        remediation = build_remediation_rows(top_offender, ownership, retry_analysis)
        definite_4xx = [row for row in traffic_records if row.get("is_4xx") == "True"]
        summary = build_ip_summary(definite_4xx if definite_4xx else traffic_records)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        prefix = safe_filename(args.output_prefix)
        detail_csv = os.path.join(args.output_dir, f"{prefix}_{timestamp}_details.csv")
        summary_csv = os.path.join(
            args.output_dir, f"{prefix}_{timestamp}_ip_summary.csv"
        )
        json_report = os.path.join(args.output_dir, f"{prefix}_{timestamp}.json")
        html_report = os.path.join(args.output_dir, f"{prefix}_{timestamp}.html")

        detail_fields = [
            "source",
            "timestamp_utc",
            "source_ip",
            "status",
            "http_method",
            "resource_path",
            "request_id",
            "error",
            "path_matched",
            "is_4xx",
            "log_group",
            "log_stream",
            "message",
        ]
        summary_fields = [
            "source_ip",
            "total_requests",
            "4xx_requests",
            "statuses",
            "methods",
            "paths",
            "unique_request_ids",
            "first_seen_utc",
            "last_seen_utc",
        ]
        metadata = {
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "aws_account": identity.get("Account", ""),
            "caller_arn": identity.get("Arn", ""),
            "region": args.region,
            "api_name": args.api_name,
            "rest_api_id": rest_api_id,
            "stage": args.stage,
            "resource_path": args.resource_path,
            "investigation_hours": round((end_time - start_time).total_seconds() / 3600, 2),
            "traffic_analytics_source": traffic_source_note,
            "api_access_records": len(api_access_matching),
            "api_access_records_with_ip": len(access_with_ip),
            "input_timezone": "IST (UTC+05:30)",
            "start_time_ist": start_time.astimezone(IST).isoformat(),
            "end_time_ist": end_time.astimezone(IST).isoformat(),
            "aws_query_start_utc": start_time.isoformat(),
            "aws_query_end_utc": end_time.isoformat(),
            "access_log_group": access_log_group or "",
            "execution_log_group": execution_log_group or "",
            "lambda_log_group": args.lambda_log_group,
            "lambda_log_stream": args.lambda_log_stream,
            "auto_discovered_lambda_functions": discovered_lambda_functions,
            "auto_discovered_lambda_log_groups": discovered_lambda_log_groups,
            "total_parsed_records": len(all_records),
            "matching_records": len(matching),
            "definite_4xx_records": len(definite_4xx),
            "automatically_detected_ip": detected_ip,
            "search_regions": ",".join(search_regions),
            "correlation_window_seconds": args.correlation_window,
            "alert_threshold": args.alert_threshold,
            "lambda_error_records": len(lambda_error_records),
        }

        write_csv_file(detail_csv, matching, detail_fields)
        write_csv_file(summary_csv, summary, summary_fields)
        with open(json_report, "w", encoding="utf-8") as handle:
            json.dump(
                {
                    "metadata": metadata,
                    "top_offender": top_offender,
                    "aws_resource_matches": ownership,
                    "retry_analysis": retry_analysis,
                    "lambda_evidence": lambda_evidence,
                    "access_log_evidence": access_evidence,
                    "remediation": remediation,
                    "ip_summary": summary,
                    "records": matching,
                },
                handle,
                indent=2,
                ensure_ascii=False,
            )
        write_html_report(
            html_report,
            metadata,
            summary,
            matching,
            top_offender,
            ownership,
            lambda_evidence,
            retry_analysis,
            access_evidence,
            remediation,
        )

        print("\n" + "=" * 80)
        print("INVESTIGATION SUMMARY")
        print("=" * 80)
        print(f"Total parsed records : {len(all_records)}")
        print(f"API records with IP  : {len(traffic_records)}")
        print(f"Lambda error records : {len(lambda_error_records)}")
        print(f"Definite 4XX records : {len(definite_4xx)}")
        print("\nTop source IPs:")
        if summary:
            for row in summary[:20]:
                print(
                    f"{row['source_ip']:<22} "
                    f"Total={row['total_requests']:<6} "
                    f"4XX={row['4xx_requests']:<6} "
                    f"Statuses={row['statuses']}"
                )
        else:
            print("No matching source-IP records found.")

        print("\nGenerated reports:")
        for filename in (detail_csv, summary_csv, json_report, html_report):
            print(f"  {os.path.abspath(filename)}")

        if not traffic_records:
            print("\nWARNING: No API Gateway records with a valid source IP were found in the selected range.")
            print("Check the API Gateway access-log group and its log format; Lambda logs are still included as error evidence.")
        return 0

    except NoCredentialsError:
        print("ERROR: AWS credentials were not found. Use AWS CLI credentials or --profile.")
        return 1
    except (ClientError, BotoCoreError) as error:
        print(f"ERROR: AWS operation failed: {error}")
        return 1
    except KeyboardInterrupt:
        print("\nInvestigation cancelled.")
        return 130
    except Exception as error:
        print(f"ERROR: Unexpected failure: {type(error).__name__}: {error}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
