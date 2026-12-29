from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

import boto3


def get_logs_client(region_name: str | None = None):
    return boto3.client("logs", region_name=region_name)


def resolve_log_group_name(api_name: str, region_name: str | None = None) -> str:
    client = get_logs_client(region_name)
    paginator = client.get_paginator("describe_log_groups")
    for page in paginator.paginate():
        for log_group in page.get("logGroups", []):
            name = log_group.get("logGroupName", "")
            if name.endswith(f"/{api_name}") or name.endswith(api_name):
                return name
    return f"/aws/apigateway/{api_name}"


def _logs_insights_regex(value: str) -> str:
    """Escape a value for use inside a CloudWatch Logs Insights /regex/."""
    return re.escape(value).replace("/", r"\/")


def build_api_gateway_logs_query(stage: str, resource: str) -> str:
    resource_pattern = _logs_insights_regex(resource)
    stage_pattern = _logs_insights_regex(stage)
    return (
        'fields @timestamp, @message '
        '| filter (@message like /status[=: ]+5\\d\\d/ '
        'or @message like /"status"\\s*:\\s*5\\d\\d/) '
        f'and (@message like /"resourcePath"\\s*:\\s*"{resource_pattern}"/ '
        f'or @message like /"resource"\\s*:\\s*"{resource_pattern}"/) '
        f'and @message like /{stage_pattern}/ '
        '| sort @timestamp desc | limit 50'
    )


def fetch_api_gateway_logs(
    api_name: str,
    stage: str,
    resource: str,
    hours: int = 1,
    region_name: str | None = None,
) -> List[Dict[str, Any]]:
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(hours=hours)
    client = get_logs_client(region_name)
    log_group_name = resolve_log_group_name(api_name, region_name)

    query = build_api_gateway_logs_query(stage=stage, resource=resource)

    response = client.start_query(
        logGroupName=log_group_name,
        startTime=int(start_time.timestamp()),
        endTime=int(end_time.timestamp()),
        queryString=query,
    )
    query_id = response["queryId"]

    results = []
    while True:
        status = client.get_query_results(queryId=query_id)
        if status.get("status") == "Complete":
            results = status.get("results", [])
            break
        if status.get("status") in {"Failed", "Cancelled", "Timeout", "Unknown"}:
            break
        time.sleep(1)

    cleaned_logs: List[Dict[str, Any]] = []
    for item in results:
        payload = {}
        for field in item:
            key = field["field"]
            value = field["value"]
            if key == "@message":
                try:
                    payload["message"] = json.loads(value)
                except json.JSONDecodeError:
                    payload["message"] = value
            else:
                payload[key] = value
        cleaned_logs.append(payload)
    return cleaned_logs
