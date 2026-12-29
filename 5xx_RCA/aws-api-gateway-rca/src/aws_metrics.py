from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

import boto3


def get_cloudwatch_client(region_name: str | None = None):
    return boto3.client("cloudwatch", region_name=region_name)


def build_metric_dimensions(api_name: str, stage: str | None = None, resource: str | None = None):
    dimensions = [{"Name": "ApiName", "Value": api_name}]
    if stage:
        dimensions.append({"Name": "Stage", "Value": stage})
    if resource:
        dimensions.append({"Name": "Resource", "Value": resource})
    return dimensions


def fetch_api_gateway_metrics(
    api_name: str,
    stage: str,
    resource: str,
    hours: int = 1,
    region_name: str | None = None,
) -> Dict[str, Any]:
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(hours=hours)
    client = get_cloudwatch_client(region_name)

    metric_names = ["Count", "4XXError", "5XXError", "Latency", "IntegrationLatency"]
    raw_metrics: Dict[str, List[Dict[str, Any]]] = {}

    for metric_name in metric_names:
        response = client.get_metric_statistics(
            Namespace="AWS/ApiGateway",
            MetricName=metric_name,
            Dimensions=build_metric_dimensions(api_name, stage, resource),
            StartTime=start_time,
            EndTime=end_time,
            Period=300,
            Statistics=["Sum", "Average", "Maximum", "SampleCount"],
        )
        raw_metrics[metric_name] = response.get("Datapoints", [])

    total_requests = sum((point.get("Sum") or 0) for point in raw_metrics.get("Count", []))
    total_5xx = sum((point.get("Sum") or 0) for point in raw_metrics.get("5XXError", []))
    total_4xx = sum((point.get("Sum") or 0) for point in raw_metrics.get("4XXError", []))
    latency_values = [point.get("Maximum") or 0 for point in raw_metrics.get("Latency", [])]
    integration_latency_values = [point.get("Maximum") or 0 for point in raw_metrics.get("IntegrationLatency", [])]
    max_latency = max(latency_values, default=0)
    max_integration_latency = max(integration_latency_values, default=0)

    response = {
        "api_name": api_name,
        "stage": stage,
        "resource": resource,
        "hours": hours,
        "start_time": start_time.isoformat(),
        "end_time": end_time.isoformat(),
        "summary": {
            "total_requests": round(total_requests, 2),
            "total_4xx": round(total_4xx, 2),
            "total_5xx": round(total_5xx, 2),
            "four_xx_rate": round((total_4xx / total_requests * 100) if total_requests else 0.0, 4),
            "five_xx_rate": round((total_5xx / total_requests * 100) if total_requests else 0.0, 4),
            "max_latency_ms": round(max_latency, 2),
            "max_integration_latency_ms": round(max_integration_latency, 2),
        },
        "metrics": raw_metrics,
    }
    return response
