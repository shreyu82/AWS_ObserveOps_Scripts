#!/usr/bin/env python3
"""
DemandResponse API Gateway 4XX and Source-IP Investigator

Purpose:
- Find the API Gateway REST API named demandresponse.
- Inspect the production stage.
- Detect the API Gateway access-log group.
- Search for /partnerequipmentdata requests.
- Identify 4XX responses and calling source IP addresses.
- Search the specified Lambda log stream.
- Generate:
    1. Detailed CSV
    2. Source-IP summary CSV
    3. JSON report
    4. HTML dashboard

Requirements:
    python -m pip install boto3
"""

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

from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    NoCredentialsError,
)


# ---------------------------------------------------------------------------
# Default configuration
# ---------------------------------------------------------------------------

DEFAULT_REGION = "us-east-1"
DEFAULT_API_NAME = "demandresponse"
DEFAULT_STAGE_NAME = "production"
DEFAULT_RESOURCE_PATH = "/partnerequipmentdata"

DEFAULT_LAMBDA_LOG_GROUP = "/aws/lambda/demandresponse"

DEFAULT_LAMBDA_LOG_STREAM = (
    "2026/08/17/[2410]5ca3b68b58ea4ae188bae94fdead1bd6"
)


# ---------------------------------------------------------------------------
# Regular expressions
# ---------------------------------------------------------------------------

IP_REGEX = re.compile(
    r"(?<![\d.])"
    r"("
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(?:\."
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}"
    r")"
    r"(?![\d.])"
)

STATUS_REGEXES = [
    re.compile(
        r'(?i)["\']?'
        r'(?:status|statusCode|status_code|responseStatus)'
        r'["\']?\s*[:=]\s*["\']?([1-5]\d{2})'
    ),
    re.compile(
        r"(?i)\bstatus(?:\s+code)?\s*[:=]?\s*([1-5]\d{2})\b"
    ),
]

REQUEST_ID_REGEXES = [
    re.compile(
        r'(?i)["\']?'
        r'(?:requestId|request_id|extendedRequestId|awsRequestId)'
        r'["\']?\s*[:=]\s*["\']?([A-Za-z0-9._:/-]+)'
    ),
    re.compile(
        r"(?i)\brequest\s+id\s*[:=]\s*([A-Za-z0-9._:/-]+)"
    ),
]

METHOD_REGEX = re.compile(
    r"\b(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\b",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Command-line arguments
# ---------------------------------------------------------------------------

def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Investigate API Gateway 4XX requests and source IPs "
            "for the demandresponse REST API."
        )
    )

    parser.add_argument(
        "--region",
        default=DEFAULT_REGION,
        help=f"AWS region. Default: {DEFAULT_REGION}",
    )

    parser.add_argument(
        "--profile",
        default=None,
        help="Optional AWS CLI profile name.",
    )

    parser.add_argument(
        "--api-name",
        default=DEFAULT_API_NAME,
        help=f"REST API name. Default: {DEFAULT_API_NAME}",
    )

    parser.add_argument(
        "--stage",
        default=DEFAULT_STAGE_NAME,
        help=f"API Gateway stage. Default: {DEFAULT_STAGE_NAME}",
    )

    parser.add_argument(
        "--resource-path",
        default=DEFAULT_RESOURCE_PATH,
        help=f"API resource path. Default: {DEFAULT_RESOURCE_PATH}",
    )

    parser.add_argument(
        "--hours",
        type=int,
        default=24,
        help="Number of previous hours to investigate. Default: 24",
    )

    parser.add_argument(
        "--lambda-log-group",
        default=DEFAULT_LAMBDA_LOG_GROUP,
        help=f"Lambda log group. Default: {DEFAULT_LAMBDA_LOG_GROUP}",
    )

    parser.add_argument(
        "--lambda-log-stream",
        default=DEFAULT_LAMBDA_LOG_STREAM,
        help="Specific Lambda log stream to inspect.",
    )

    parser.add_argument(
        "--access-log-group",
        default=None,
        help=(
            "Optional API Gateway access-log group override. "
            "If omitted, the script attempts automatic detection."
        ),
    )

    parser.add_argument(
        "--output-prefix",
        default="demandresponse_4xx_ip_rca",
        help="Prefix for generated report files.",
    )

    parser.add_argument(
        "--query-timeout",
        type=int,
        default=180,
        help="CloudWatch Logs Insights timeout in seconds.",
    )

    return parser.parse_args()


# ---------------------------------------------------------------------------
# AWS session
# ---------------------------------------------------------------------------

def create_session(
    region: str,
    profile: Optional[str],
) -> boto3.Session:

    if profile:
        return boto3.Session(
            profile_name=profile,
            region_name=region,
        )

    return boto3.Session(region_name=region)


# ---------------------------------------------------------------------------
# Generic helper functions
# ---------------------------------------------------------------------------

def recursive_find(
    value: Any,
    wanted_keys: Tuple[str, ...],
) -> Optional[Any]:
     """
    Recursively search dictionaries/lists for a matching key.
    """

    wanted = {
        key.lower()
        for key in wanted_keys
    }

    if isinstance(value, dict):

        for key, child in value.items():

            if (
                str(key).lower() in wanted
                and child not in (None, "")
            ):
                return child

        for child in value.values():

            found = recursive_find(
                child,
                wanted_keys,
            )

            if found not in (None, ""):
                return found

    elif isinstance(value, list):

        for child in value:

            found = recursive_find(
                child,
                wanted_keys,
            )

            if found not in (None, ""):
                return found

    return None


def try_parse_json(
    message: str,
) -> Optional"""
    Parse a complete JSON log message or embedded JSON object.
    """

    text = message.strip()

    if not text:
        return None

    try:
        return json.loads(text)

    except json.JSONDecodeError:
        pass

    first_brace = text.find("{")
    last_brace = text.rfind("}")

    if first_brace >= 0 and last_brace > first_brace:

        candidate = text[
            first_brace:last_brace + 1
        ]

        try:
            return json.loads(candidate)

        except json.JSONDecodeError:
            return None

    return None


def normalize_path(
    value: Any,
) -> str:

    if value is None:
        return ""

    path = str(value).strip().lower()

    if path and not path.startswith("/"):
        path = "/" + path

    return path.rstrip("/") or "/"


def utc_iso_from_milliseconds(
    timestamp_ms: Optional[int],
) -> str:

    if timestamp_ms is None:
        return ""

    return datetime.fromtimestamp(
        timestamp_ms / 1000,
        tz=timezone.utc,
    ).isoformat()


def safe_filename(
    value: str,
) -> str:

    return re.sub(
        r"[^A-Za-z0-9._-]+",
        "_",
        value,
    )


# ---------------------------------------------------------------------------
# Log field extraction
# ---------------------------------------------------------------------------

def extract_source_ip(
    message: str,
    parsed_json: Optional[Any],
) -> str:

    if parsed_json is not None:

        value = recursive_find(
            parsed_json,
            (
                "sourceIp",
                "source_ip",
                "clientIp",
                "client_ip",
                "remoteIp",
                "remote_ip",
                "ip",
                "x-forwarded-for",
                "x_forwarded_for",
            ),
        )

        if value:

            candidate = (
                str(value)
                .split(",")[0]
                .strip()
            )

            if IP_REGEX.fullmatch(candidate):
                return candidate

    match = IP_REGEX.search(message)

    if match:
        return match.group(1)

    return ""


def extract_status(
    message: str,
    parsed_json: Optional[Any],
) -> str:

    if parsed_json is not None:

        value = recursive_find(
            parsed_json,
            (
                "status",
                "statusCode",
                "status_code",
                "responseStatus",
                "response_status",
            ),
        )

        if value is not None:

            match = re.search(
                r"\b([1-5]\d{2})\b",
                str(value),
            )

            if match:
                return match.group(1)

    for regex in STATUS_REGEXES:

        match = regex.search(message)

        if match:
            return match.group(1)

    return ""


def extract_request_id(
    message: str,
    parsed_json: Optional[Any],
) -> str:

    if parsed_json is not None:

        value = recursive_find(
            parsed_json,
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


def extract_http_method(
    message: str,
    parsed_json: Optional[Any],
) -> str:

    if parsed_json is not None:

        value = recursive_find(
            parsed_json,
            (
                "httpMethod",
                "http_method",
                "method",
            ),
        )

        if value:
            return str(value).upper()

    match = METHOD_REGEX.search(message)

    if match:
        return match.group(1).upper()

    return ""


def extract_resource_path(
    message: str,
    parsed_json: Optional[Any],
) -> str:

    if parsed_json is not None:

        value = recursive_find(
            parsed_json,
            (
                "resourcePath",
                "resource_path",
                "path",
                "rawPath",
                "raw_path",
                "routeKey",
                "route_key",
            ),
        )

        if value:
            return str(value)

    match = re.search(
        r"(?i)"
        r"(/partnerequipmentdata"
        r"(?:/[^\s?\"']*)?)",
        message,
    )

    if match:
        return match.group(1)

    return ""


def extract_error(
    message: str,
    parsed_json: Optional[Any],
) -> str:

    if parsed_json is not None:

        value = recursive_find(
            parsed_json,
            (
                "error",
                "errorMessage",
                "error_message",
                "exception",
                "integrationError",
                "integration_error",
                "responseMessage",
                "response_message",
            ),
        )

        if value:
            return str(value)[:1000]

    lowered = message.lower()

    error_keywords = (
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

    if any(
        keyword in lowered
        for keyword in error_keywords
    ):
        return (
            message.replace("\n", " ")
            .strip()[:1000]
        )

    return ""


def parse_log_record(
    source: str,
    timestamp: str,
    log_group: str,
    log_stream: str,
    message: str,
) -> Dict[str, str]:

    parsed_json = try_parse_json(message)

    return {
        "source": source,
        "timestamp_utc": timestamp,
        "source_ip": extract_source_ip(
            message,
            parsed_json,
        ),
        "status": extract_status(
            message,
            parsed_json,
        ),
        "http_method": extract_http_method(
            message,
            parsed_json,
        ),
        "resource_path": extract_resource_path(
            message,
            parsed_json,
        ),
        "request_id": extract_request_id(
            message,
            parsed_json,
        ),
        "error": extract_error(
            message,
            parsed_json,
        ),
        "log_group": log_group,
        "log_stream": log_stream,
        "message": (
            message.replace("\x00", "")
            .strip()
        ),
    }


# ---------------------------------------------------------------------------
# API Gateway discovery
# ---------------------------------------------------------------------------

def find_rest_api(
    apigateway_client: Any,
    api_name: str,
) -> Optional[Dict[str, Any]]:

    position = None

    while True:

        parameters: Dict[str, Any] = {
            "limit": 500,
        }

        if position:
            parameters["position"] = position

        response = apigateway_client.get_rest_apis(
            **parameters
        )

        for api in response.get("items", []):

            if (
                api.get("name", "").lower()
                == api_name.lower()
            ):
                return api

        position = response.get("position")

        if not position:
            break

    return None


def get_stage_details(
    apigateway_client: Any,
    rest_api_id: str,
    stage_name: str,
) -> Optional[Dict[str, Any]]:

    try:
        return apigateway_client.get_stage(
            restApiId=rest_api_id,
            stageName=stage_name,
        )

    except ClientError as error:

        print(
            "WARNING: Unable to retrieve API Gateway stage: "
            f"{error}"
        )

        return None


def access_log_arn_to_name(
    arn: str,
) -> str:

    marker = ":log-group:"

    if marker not in arn:
        return arn

    value = arn.split(
        marker,
        1,
    )[1]

    if value.endswith(":*"):
        value = value[:-2]

    return value


def locate_execution_log_group(
    logs_client: Any,
    rest_api_id: str,
    stage_name: str,
) -> Optionalgroup_name = (
        f"API-Gateway-Execution-Logs_"
        f"{rest_api_id}/{stage_name}"
    )

    try:

        response = logs_client.describe_log_groups(
            logGroupNamePrefix=group_name,
            limit=50,
        )

        for group in response.get(
            "logGroups",
            [],
        ):

            if (
                group.get("logGroupName")
                == group_name
            ):
                return group_name

    except ClientError as error:

        print(
            "WARNING: Unable to inspect execution log group: "
            f"{error}"
        )

    return None


# ---------------------------------------------------------------------------
# CloudWatch Logs Insights
# ---------------------------------------------------------------------------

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
    started_at = time.time()

    while True:

        result = logs_client.get_query_results(
            queryId=query_id
        )

        status = result.get(
            "status",
            "Unknown",
        )

        if status == "Complete":

            rows = []

            for query_row in result.get(
                "results",
                [],
            ):

                row = {
                    item["field"]: item.get(
                        "value",
                        "",
                    )
                    for item in query_row
                }

                rows.append(row)

            return rows

        if status in (
            "Failed",
            "Cancelled",
            "Timeout",
            "Unknown",
        ):
            raise RuntimeError(
                "CloudWatch Logs Insights query "
                f"ended with status: {status}"
            )

        elapsed = time.time() - started_at

        if elapsed > timeout_seconds:

            try:
                logs_client.stop_query(
                    queryId=query_id
                )

            except ClientError:
                pass

            raise TimeoutError(
                "CloudWatch Logs Insights query exceeded "
                f"{timeout_seconds} seconds."
            )

        time.sleep(2)


def build_resource_query(
    resource_path: str,
) -> str:

    escaped_path = resource_path.replace(
        "/",
        r"\/",
    )

    return (
        "fields @timestamp, @message, @logStream\n"
        f"| filter @message like /(?i){escaped_path}/\n"
        "| sort @timestamp desc\n"
        "| limit 10000"
    )


def search_log_group(
    logs_client: Any,
    log_group: str,
    resource_path: str,
    start_seconds: int,
    end_seconds: int,
    timeout_seconds: int,
    source: str,
) -> List[Dict[str, str]]:

    query = build_resource_query(
        resource_path
    )

    rows = run_logs_insights_query(
        logs_client=logs_client,
        log_group=log_group,
        query_string=query,
        start_seconds=start_seconds,
        end_seconds=end_seconds,
        timeout_seconds=timeout_seconds,
    )

    records = []

    for row in rows:

        record = parse_log_record(
            source=source,
            timestamp=row.get(
                "@timestamp",
                "",
            ),
            log_group=log_group,
            log_stream=row.get(
                "@logStream",
                "",
            ),
            message=row.get(
                "@message",
                "",
            ),
        )

        records.append(record)

    return records


# ---------------------------------------------------------------------------
# Lambda log stream
# ---------------------------------------------------------------------------

def lambda_log_stream_exists(
    logs_client: Any,
    log_group: str,
    log_stream: str,
) -> bool:

    try:

        response = logs_client.describe_log_streams(
            logGroupName=log_group,
            logStreamNamePrefix=log_stream,
            limit=50,
        )

        return any(
            item.get("logStreamName") == log_stream
            for item in response.get(
                "logStreams",
                [],
            )
        )

    except ClientError as error:

        print(
            "WARNING: Unable to verify Lambda log stream: "
            f"{error}"
        )

        return False


def fetch_lambda_log_stream(
    logs_client: Any,
    log_group: str,
    log_stream: str,
    start_ms: int,
    end_ms: int,
) -> List[Dict[str, str]]:

    if not lambda_log_stream_exists(
        logs_client,
        log_group,
        log_stream,
    ):

        print(
            "WARNING: Lambda log stream was not found."
        )

        print(f"Log group : {log_group}")
        print(f"Log stream: {log_stream}")

        return []

    records = []
    next_token = None

    while True:

        parameters: Dict[str, Any] = {
            "logGroupName": log_group,
            "logStreamNames": [
                log_stream
            ],
            "startTime": start_ms,
            "endTime": end_ms,
            "interleaved": True,
            "limit": 10000,
        }

        if next_token:
            parameters["nextToken"] = next_token

        response = logs_client.filter_log_events(
            **parameters
        )

        for event in response.get(
            "events",
            [],
        ):

            timestamp = utc_iso_from_milliseconds(
                event.get("timestamp")
            )

            record = parse_log_record(
                source="lambda",
                timestamp=timestamp,
                log_group=log_group,
                log_stream=log_stream,
                message=event.get(
                    "message",
                    "",
                ),
            )

            records.append(record)

        new_token = response.get(
            "nextToken"
        )

        if (
            not new_token
            or new_token == next_token
        ):
            break

        next_token = new_token

    return records


# ---------------------------------------------------------------------------
# Record filtering and summary
# ---------------------------------------------------------------------------

def filter_matching_records(
    records: List[Dict[str, str]],
    resource_path: str,
) -> List[Dict[str, str]]:

    expected_path = normalize_path(
        resource_path
    )

    matching = []

    for record in records:

        status = record.get(
            "status",
            "",
        )

        parsed_path = normalize_path(
            record.get(
                "resource_path",
                "",
            )
        )

        message = record.get(
            "message",
            "",
        ).lower()

        path_matches = (
            expected_path in parsed_path
            or resource_path.lower() in message
        )

        is_4xx = (
            status.isdigit()
            and 400 <= int(status) <= 499
        )

        record["path_matched"] = str(
            path_matches
        )

        record["is_4xx"] = str(
            is_4xx
        )

        if path_matches and (
            is_4xx
            or record.get("source") == "lambda"
        ):
            matching.append(record)

    return matching


def build_ip_summary(
    records: List[Dict[str, str]],
) -> List[Dict[str, Any]]:

    data = defaultdict(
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

        source_ip = (
            record.get("source_ip")
            or "IP_NOT_LOGGED"
        )

        item = data[source_ip]

        item["total_requests"] += 1

        status = record.get(
            "status",
            "",
        )

        if status:

            item["statuses"][status] += 1

            if (
                status.isdigit()
                and 400 <= int(status) <= 499
            ):
                item["4xx_requests"] += 1

        method = record.get(
            "http_method",
            "",
        )

        if method:
            item["methods"][method] += 1

        resource_path = record.get(
            "resource_path",
            "",
        )

        if resource_path:
            item["paths"][resource_path] += 1

        request_id = record.get(
            "request_id",
            "",
        )

        if request_id:
            item["request_ids"].add(request_id)

        timestamp = record.get(
            "timestamp_utc",
            "",
        )

        if timestamp:

            if (
                not item["first_seen_utc"]
                or timestamp < item["first_seen_utc"]
            ):
                item["first_seen_utc"] = timestamp

            if (
                not item["last_seen_utc"]
                or timestamp > item["last_seen_utc"]
            ):
                item["last_seen_utc"] = timestamp

    summary = []

    for source_ip, item in data.items():

        summary.append(
            {
                "source_ip": source_ip,
                "total_requests": (
                    item["total_requests"]
                ),
                "4xx_requests": (
                    item["4xx_requests"]
                ),
                "statuses": ", ".join(
                    f"{status}:{count}"
                    for status, count
                    in item["statuses"].most_common()
                ),
                "methods": ", ".join(
                    f"{method}:{count}"
                    for method, count
                    in item["methods"].most_common()
                ),
                "paths": ", ".join(
                    f"{path}:{count}"
                    for path, count
                    in item["paths"].most_common(10)
                ),
                "unique_request_ids": len(
                    item["request_ids"]
                ),
                "first_seen_utc": (
                    item["first_seen_utc"]
                ),
                "last_seen_utc": (
                    item["last_seen_utc"]
                ),
            }
        )

    summary.sort(
        key=lambda row: (
            row["4xx_requests"],
            row["total_requests"],
        ),
        reverse=True,
    )

    return summary


# ---------------------------------------------------------------------------
# Report generation
# ---------------------------------------------------------------------------

def write_csv(
    filename: str,
    rows: List[Dict[str, Any]],
    fieldnames: List[str],
) -> None:

    with open(
        filename,
        "w",
        newline="",
        encoding="utf-8-sig",
    ) as csv_file:

        writer = csv.DictWriter(
            csv_file,
            fieldnames=fieldnames,
            extrasaction="ignore",
        )

        writer.writeheader()
        writer.writerows(rows)


def create_html_table(
    rows: List[Dict[str, Any]],
    columns: List[str],
) -> str:

    if not rows:
        return "<p>No matching records found.</p>"

    header = "".join(
        f"<th>{html.escape(column)}</th>"
        for column in columns
    )

    body_rows = []

    for row in rows:

        cells = "".join(
            "<td>"
            + html.escape(
                str(
                    row.get(
                        column,
                        "",
                    )
                )
            )
            + "</td>"
            for column in columns
        )

        body_rows.append(
            f"<tr>{cells}</tr>"
        )

    return (
        "<div class='table-container'>"
        "<table>"
        f"<thead><tr>{header}</tr></thead>"
        f"<tbody>{''.join(body_rows)}</tbody>"
        "</table>"
        "</div>"
    )


def write_html_report(
    filename: str,
    metadata: Dict[str, Any],
    ip_summary: List[Dict[str, Any]],
    records: List[Dict[str, str]],
) -> None:

    metadata_rows = [
        {
            "setting": key,
            "value": value,
        }
        for key, value in metadata.items()
    ]

    summary_columns = [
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

    detail_columns = [
        "source",
        "timestamp_utc",
        "source_ip",
        "status",
        "http_method",
        "resource_path",
        "request_id",
        "error",
        "log_group",
        "log_stream",
        "message",
    ]

    document = f"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta
    name="viewport"
    content="width=device-width, initial-scale=1.0"
>
<title>DemandResponse 4XX Source-IP RCA</title>

<style>
body {{
    margin: 0;
    background: #f4f7fb;
    color: #172033;
    font-family: Arial, Helvetica, sans-serif;
}}

.container {{
    max-width: 1600px;
    margin: auto;
    padding: 24px;
}}

section {{
    background: white;
    padding: 20px;
    margin-bottom: 20px;
    border-radius: 12px;
    box-shadow: 0 2px 12px rgba(0, 0, 0, 0.08);
}}

.warning {{
    background: #fff5df;
    border-left: 5px solid #f5a623;
    padding: 14px;
    border-radius: 8px;
}}

.table-container {{
    overflow-x: auto;
}}

table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
}}

th {{
    background: #243b64;
    color: white;
    text-align: left;
}}

th,
td {{
    border: 1px solid #dfe5ee;
    padding: 9px;
    vertical-align: top;
    overflow-wrap: anywhere;
}}

tbody tr:nth-child(even) {{
    background: #f8fafc;
}}
</style>
</head>

<body>
<div class="container">

<h1>DemandResponse 4XX Source-IP RCA</h1>

<p>
API Gateway and Lambda log investigation report
</p>

<section>
<h2>Important Finding</h2>

<div class="warning">
If an address appears as
<strong>IP_NOT_LOGGED</strong>,
the current Lambda or API Gateway log format does not contain
the caller IP. Enable API Gateway access logging with
<code>$context.identity.sourceIp</code>.
</div>
</section>

<section>
<h2>Investigation Settings</h2>

{
    create_html_table(
        metadata_rows,
        ["setting", "value"],
    )
}
</section>

<section>
<h2>Source-IP Summary</h2>

{
    create_html_table(
        ip_summary,
        summary_columns,
    )
}
</section>

<section>
<h2>Detailed Log Events</h2>

{
    create_html_table(
        records,
        detail_columns,
    )
}
</section>

</div>
</body>
</html>
"""

    with open(
        filename,
        "w",
        encoding="utf-8",
    ) as html_file:

        html_file.write(document)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> int:

    args = parse_arguments()

    if args.hours <= 0:

        print(
            "ERROR: --hours must be greater than zero."
        )

        return 2

    end_time = datetime.now(
        timezone.utc
    )

    start_time = end_time - timedelta(
        hours=args.hours
    )

    start_seconds = int(
        start_time.timestamp()
    )

    end_seconds = int(
        end_time.timestamp()
    )

    start_ms = start_seconds * 1000
    end_ms = end_seconds * 1000

    print("=" * 80)
    print(
        "DemandResponse API Gateway 4XX "
        "and Source-IP Investigator"
    )
    print("=" * 80)

    print(f"Region        : {args.region}")
    print(f"API name      : {args.api_name}")
    print(f"Stage         : {args.stage}")
    print(f"Resource      : {args.resource_path}")
    print(f"Start UTC     : {start_time.isoformat()}")
    print(f"End UTC       : {end_time.isoformat()}")
    print(f"Lambda group  : {args.lambda_log_group}")
    print(f"Lambda stream : {args.lambda_log_stream}")
    print()

    try:

        session = create_session(
            args.region,
            args.profile,
        )

        sts_client = session.client("sts")
        logs_client = session.client("logs")
        apigateway_client = session.client(
            "apigateway"
        )

        identity = sts_client.get_caller_identity()

        print(
            f"AWS account    : "
            f"{identity.get('Account')}"
        )

        print(
            f"Caller ARN     : "
            f"{identity.get('Arn')}"
        )

        rest_api = find_rest_api(
            apigateway_client,
            args.api_name,
        )

        rest_api_id = ""
        access_log_group = args.access_log_group
        execution_log_group = None

        if rest_api:

            rest_api_id = rest_api.get(
                "id",
                "",
            )

            print(f"REST API ID    : {rest_api_id}")

            stage_details = get_stage_details(
                apigateway_client,
                rest_api_id,
                args.stage,
            )

            if stage_details:

                access_settings = stage_details.get(
                    "accessLogSettings",
                    {},
                )

                destination_arn = access_settings.get(
                    "destinationArn",
                    "",
                )

                if (
                    not access_log_group
                    and destination_arn
                ):
                    access_log_group = (
                        access_log_arn_to_name(
                            destination_arn
                        )
                    )

                execution_log_group = (
                    locate_execution_log_group(
                        logs_client,
                        rest_api_id,
                        args.stage,
                    )
                )

        else:

            print(
                "WARNING: REST API was not found: "
                f"{args.api_name}"
            )

        print(
            "Access log group: "
            f"{access_log_group or 'Not detected'}"
        )

        print(
            "Execution group : "
            f"{execution_log_group or 'Not detected'}"
        )

        all_records: List[
            Dict[str, str]
        ] = []

        # API Gateway access logs
        if access_log_group:

            print()
            print(
                "Searching API Gateway access logs..."
            )

            try:

                access_records = search_log_group(
                    logs_client=logs_client,
                    log_group=access_log_group,
                    resource_path=args.resource_path,
                    start_seconds=start_seconds,
                    end_seconds=end_seconds,
                    timeout_seconds=args.query_timeout,
                    source="api_gateway_access",
                )

                all_records.extend(
                    access_records
                )

                print(
                    "API Gateway access events: "
                    f"{len(access_records)}"
                )

            except (
                ClientError,
                RuntimeError,
                TimeoutError,
            ) as error:

                print(
                    "WARNING: Access-log query failed: "
                    f"{error}"
                )

        else:

            print()
            print(
                "WARNING: API Gateway access logging "
                "was not detected."
            )

        # API Gateway execution logs
        if execution_log_group:

            print()
            print(
                "Searching API Gateway execution logs..."
            )

            try:

                execution_records = search_log_group(
                    logs_client=logs_client,
                    log_group=execution_log_group,
                    resource_path=args.resource_path,
                    start_seconds=start_seconds,
                    end_seconds=end_seconds,
                    timeout_seconds=args.query_timeout,
                    source="api_gateway_execution",
                )

                all_records.extend(
                    execution_records
                )

                print(
                    "API Gateway execution events: "
                    f"{len(execution_records)}"
                )

            except (
                ClientError,
                RuntimeError,
                TimeoutError,
            ) as error:

                print(
                    "WARNING: Execution-log query failed: "
                    f"{error}"
                )

        # Lambda log stream
        print()
        print(
            "Searching specified Lambda log stream..."
        )

        lambda_records = fetch_lambda_log_stream(
            logs_client=logs_client,
            log_group=args.lambda_log_group,
            log_stream=args.lambda_log_stream,
            start_ms=start_ms,
            end_ms=end_ms,
        )

        all_records.extend(
            lambda_records
        )

        print(
            "Lambda events: "
            f"{len(lambda_records)}"
        )

        matching_records = filter_matching_records(
            all_records,
            args.resource_path,
        )

        definite_4xx_records = [
            record
            for record in matching_records
            if record.get("is_4xx") == "True"
        ]

        summary_records = (
            definite_4xx_records
            if definite_4xx_records
            else matching_records
        )

        ip_summary = build_ip_summary(
            summary_records
        )

        timestamp_suffix = datetime.now().strftime(
            "%Y%m%d_%H%M%S"
        )

        output_prefix = safe_filename(
            args.output_prefix
        )

        detail_csv = (
            f"{output_prefix}_"
            f"{timestamp_suffix}_details.csv"
        )

        summary_csv = (
            f"{output_prefix}_"
            f"{timestamp_suffix}_ip_summary.csv"
        )

        json_report = (
            f"{output_prefix}_"
            f"{timestamp_suffix}.json"
        )

        html_report = (
            f"{output_prefix}_"
            f"{timestamp_suffix}.html"
        )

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
            "generated_at_utc": (
                datetime.now(
                    timezone.utc
                ).isoformat()
            ),
            "aws_account": identity.get(
                "Account",
                "",
            ),
            "caller_arn": identity.get(
                "Arn",
                "",
            ),
            "region": args.region,
            "api_name": args.api_name,
            "rest_api_id": rest_api_id,
            "stage": args.stage,
            "resource_path": args.resource_path,
            "investigation_hours": args.hours,
            "start_time_utc": start_time.isoformat(),
            "end_time_utc": end_time.isoformat(),
            "access_log_group": (
                access_log_group or ""
            ),
            "execution_log_group": (
                execution_log_group or ""
            ),
            "lambda_log_group": (
                args.lambda_log_group
            ),
            "lambda_log_stream": (
                args.lambda_log_stream
            ),
            "total_parsed_records": len(
                all_records
            ),
            "matching_records": len(
                matching_records
            ),
            "definite_4xx_records": len(
                definite_4xx_records
            ),
        }

        write_csv(
            detail_csv,
            matching_records,
            detail_fields,
        )

        write_csv(
            summary_csv,
            ip_summary,
            summary_fields,
        )

        with open(
            json_report,
            "w",
            encoding="utf-8",
        ) as json_file:

            json.dump(
                {
                    "metadata": metadata,
                    "ip_summary": ip_summary,
                    "records": matching_records,
                },
                json_file,
                indent=2,
                ensure_ascii=False,
            )

        write_html_report(
            html_report,
            metadata,
            ip_summary,
            matching_records,
        )

        print()
        print("=" * 80)
        print("INVESTIGATION SUMMARY")
        print("=" * 80)

        print(
            f"Total parsed records : "
            f"{len(all_records)}"
        )

        print(
            f"Matching records     : "
            f"{len(matching_records)}"
        )

        print(
            f"Definite 4XX records : "
            f"{len(definite_4xx_records)}"
        )

        print()

        if ip_summary:

            print("Top source IPs:")
            print("-" * 80)

            for row in ip_summary[:20]:

                print(
                    f"{row['source_ip']:<22} "
                    f"Total={row['total_requests']:<6} "
                    f"4XX={row['4xx_requests']:<6} "
                    f"Statuses={row['statuses']}"
                )

        else:

            print(
                "No matching source-IP records found."
            )

        print()
        print("Generated reports:")

        print(
            f"Detailed CSV : "
            f"{os.path.abspath(detail_csv)}"
        )

        print(
            f"IP Summary   : "
            f"{os.path.abspath(summary_csv)}"
        )

        print(
            f"JSON Report  : "
            f"{os.path.abspath(json_report)}"
        )

        print(
            f"HTML Report  : "
            f"{os.path.abspath(html_report)}"
        )

        if any(
            row.get("source_ip")
            == "IP_NOT_LOGGED"
            for row in ip_summary
        ):

            print()
            print(
                "IMPORTANT: Some requests did not contain "
                "the source IP."
            )

            print(
                "Enable API Gateway access logging with "
                "$context.identity.sourceIp."
            )

        return 0

    except NoCredentialsError:

        print(
            "ERROR: AWS credentials were not found."
        )

        print(
            "Configure AWS CLI credentials or "
            "run the script with --profile."
        )

        return 1

    except (
        ClientError,
        BotoCoreError,
    ) as error:

        print(
            "ERROR: AWS operation failed: "
            f"{error}"
        )

        return 1

    except KeyboardInterrupt:

        print(
            "\nInvestigation cancelled."
        )

        return 130

    except Exception as error:

        print(
            "ERROR: Unexpected failure: "
            f"{type(error).__name__}: {error}"
        )

        return 1


if __name__ == "__main__":
    sys.exit(main())