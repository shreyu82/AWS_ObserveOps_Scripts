from __future__ import annotations

import argparse
import os
from pathlib import Path
from typing import Any, Dict

from aws_logs import fetch_api_gateway_logs
from aws_metrics import fetch_api_gateway_metrics
from report import generate_html_report


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Generate an HTML RCA report for API Gateway 5xx errors.")
    parser.add_argument("--api-name", default=os.getenv("API_NAME", "demandresponse"))
    parser.add_argument("--resource", default=os.getenv("API_RESOURCE", "/partnerequipmentdata/_id"))
    parser.add_argument("--stage", default=os.getenv("API_STAGE", "production"))
    parser.add_argument("--hours", type=int, default=int(os.getenv("API_LOOKBACK_HOURS", "1")))
    parser.add_argument("--region", default=os.getenv("AWS_REGION"))
    parser.add_argument("--output", default=os.getenv("REPORT_OUTPUT", "output/api_gateway_5xx_report.html"))
    return parser.parse_args()


def main() -> str:
    args = parse_args()
    report: Dict[str, Any] = {
        "api_name": args.api_name,
        "stage": args.stage,
        "resource": args.resource,
        "start_time": "N/A",
        "end_time": "N/A",
    }

    try:
        metrics = fetch_api_gateway_metrics(
            api_name=args.api_name,
            stage=args.stage,
            resource=args.resource,
            hours=args.hours,
            region_name=args.region,
        )
        logs = fetch_api_gateway_logs(
            api_name=args.api_name,
            stage=args.stage,
            resource=args.resource,
            hours=args.hours,
            region_name=args.region,
        )

        report.update(metrics)
        report["logs"] = logs
    except Exception as exc:  # pragma: no cover - runtime AWS dependency
        report["error"] = f"Unable to fetch AWS data: {exc}"

    html = generate_html_report(report, output_path=args.output)
    print(f"HTML report written to: {Path(args.output).resolve()}")
    return html


if __name__ == "__main__":
    main()