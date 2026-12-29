from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

import boto3


def get_logs_client(region_name: str | None = None):
    return boto3.client("logs", region_name=region_name)


def fetch_lambda_error_logs(
    function_name: str,
    hours: int = 1,
    region_name: str | None = None,
) -> List[Dict[str, Any]]:
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(hours=hours)
    client = get_logs_client(region_name)

    log_group_name = f"/aws/lambda/{function_name}"
    query = (
        "fields @timestamp, @message | filter @message like /ERROR/ or @message like /Task timed out/ or @message like /5\\d\\d/ "
        "| sort @timestamp desc | limit 50"
    )
    response = client.start_query(
        logGroupName=log_group_name,
        startTime=int(start_time.timestamp()),
        endTime=int(end_time.timestamp()),
        queryString=query,
    )
    query_id = response["queryId"]

    logs: List[Dict[str, Any]] = []
    while True:
        status = client.get_query_results(queryId=query_id)
        if status.get("status") == "Complete":
            logs = [
                {field["field"]: field["value"] for field in row}
                for row in status.get("results", [])
            ]
            break
        if status.get("status") in {"Failed", "Cancelled", "Timeout", "Unknown"}:
            break
        time.sleep(1)
    return logs
