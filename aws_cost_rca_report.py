 #!/usr/bin/env python3

"""
AWS Cost Explorer RCA HTML Report

Features:
- Compares the last two completed UTC days
- Finds cost increases by:
    1. AWS Service
    2. AWS Region
    3. Linked AWS Account
- Generates automated RCA findings
- Generates recommended actions
- Creates a standalone HTML report

Examples:

python aws_cost_rca_report.py --output rheemconnect_cost_rca.html

python aws_cost_rca_report.py ^
    --profile rheemconnect-core ^
    --account-name "RheemConnect Core Account" ^
    --threshold 10 ^
    --output rheemconnect_cost_rca.html
"""

import argparse
import html
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import boto3
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    NoCredentialsError,
    ProfileNotFound,
)


DIMENSIONS = {
    "service": "SERVICE",
    "region": "REGION",
    "account": "LINKED_ACCOUNT",
}

VALID_METRICS = [
    "UnblendedCost",
    "BlendedCost",
    "AmortizedCost",
    "NetAmortizedCost",
    "NetUnblendedCost",
]


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate AWS Cost Explorer RCA report in HTML format."
    )

    parser.add_argument(
        "--profile",
        help="AWS CLI or AWS SSO profile name.",
    )

    parser.add_argument(
        "--account-name",
        default="RheemConnect Core Account",
        help="Friendly AWS account name displayed in the report.",
    )

    parser.add_argument(
        "--linked-account-id",
        help="Optional linked AWS account ID used as a Cost Explorer filter.",
    )

    parser.add_argument(
        "--threshold",
        type=float,
        default=10.0,
        help="Daily AWS cost alert threshold in USD. Default: 10",
    )

    parser.add_argument(
        "--metric",
        choices=VALID_METRICS,
        default="UnblendedCost",
        help="Cost Explorer metric. Default: UnblendedCost",
    )

    parser.add_argument(
        "--top",
        type=int,
        default=10,
        help="Number of top results displayed in each section. Default: 10",
    )

    parser.add_argument(
        "--output",
        default="aws_cost_rca_report.html",
        help="Output HTML file name.",
    )

    return parser.parse_args()


def create_aws_session(profile: Optional[str]) -> boto3.Session:
    if profile:
        return boto3.Session(profile_name=profile)

    return boto3.Session()


def get_aws_identity(session: boto3.Session) -> Dict[str, str]:
    try:
        response = session.client("sts").get_caller_identity()

        return {
            "account": response.get("Account", "Unknown"),
            "arn": response.get("Arn", "Unknown"),
        }

    except (ClientError, BotoCoreError):
        return {
            "account": "Unavailable",
            "arn": "Unavailable",
        }


def calculate_date_ranges() -> Dict[str, str]:
    """
    Compare the last two completed UTC calendar days.

    Example:
    If today is 2026-08-14:

    Previous day: 2026-08-12
    Current day:  2026-08-13

    Cost Explorer end dates are exclusive.
    """

    today_utc = datetime.now(timezone.utc).date()

    return {
        "previous_start": (
            today_utc - timedelta(days=2)
        ).isoformat(),
        "previous_end": (
            today_utc - timedelta(days=1)
        ).isoformat(),
        "current_start": (
            today_utc - timedelta(days=1)
        ).isoformat(),
        "current_end": today_utc.isoformat(),
    }


def build_cost_filter(
    linked_account_id: Optional[str],
) -> Optional[Dict[str, Any]]:
    if not linked_account_id:
        return None

    return {
        "Dimensions": {
            "Key": "LINKED_ACCOUNT",
            "Values": [linked_account_id],
        }
    }


def query_cost_explorer(
    ce_client: Any,
    start_date: str,
    end_date: str,
    metric: str,
    dimension: Optional[str] = None,
    linked_account_id: Optional[str] = None,
) -> Tuple[Dict[str, float], bool]:
    """
    Query AWS Cost Explorer.

    Returns:
        Tuple containing:
        - Dictionary with cost values
        - Boolean indicating whether data is estimated
    """

    request: Dict[str, Any] = {
        "TimePeriod": {
            "Start": start_date,
            "End": end_date,
        },
        "Granularity": "DAILY",
        "Metrics": [metric],
    }

    cost_filter = build_cost_filter(linked_account_id)

    if cost_filter:
        request["Filter"] = cost_filter

    if dimension:
        request["GroupBy"] = [
            {
                "Type": "DIMENSION",
                "Key": dimension,
            }
        ]

    results: Dict[str, float] = {}
    estimated = False

    while True:
        response = ce_client.get_cost_and_usage(**request)

        for time_result in response.get("ResultsByTime", []):
            if time_result.get("Estimated", False):
                estimated = True

            if dimension:
                for group in time_result.get("Groups", []):
                    keys = group.get("Keys", [])

                    if keys and keysgroup_name = keys[0]
                    else:
                        group_name = "No Region / Global"

                    amount = float(
                        group.get("Metrics", {})
                        .get(metric, {})
                        .get("Amount", "0")
                    )

                    results[group_name] = (
                        results.get(group_name, 0.0) + amount
                    )

            else:
                amount = float(
                    time_result.get("Total", {})
                    .get(metric, {})
                    .get("Amount", "0")
                )

                results["TOTAL"] = (
                    results.get("TOTAL", 0.0) + amount
                )

        next_page_token = response.get("NextPageToken")

        if not next_page_token:
            break

        request["NextPageToken"] = next_page_token

    return results, estimated


def compare_costs(
    previous: Dict[str, float],
    current: Dict[str, float],
) -> List[Dict[str, Any]]:
    """
    Compare previous and current cost data.

    Sorts the results by highest cost increase.
    """

    comparison: List[Dict[str, Any]] = []

    all_names = set(previous.keys()) | set(current.keys())

    for name in all_names:
        previous_cost = previous.get(name, 0.0)
        current_cost = current.get(name, 0.0)
        increase = current_cost - previous_cost

        percentage: Optional[float]

        if previous_cost > 0:
            percentage = (
                increase / previous_cost
            ) * 100

        elif current_cost > 0:
            percentage = None

        else:
            percentage = 0.0

        comparison.append(
            {
                "name": name,
                "previous": previous_cost,
                "current": current_cost,
                "increase": increase,
                "percentage": percentage,
            }
        )

    comparison.sort(
        key=lambda item: item["increase"],
        reverse=True,
    )

    return comparison


def format_currency(value: float) -> str:
    if value < 0:
        return f"-${abs(value):,.4f}"

    return f"${value:,.4f}"


def format_percentage(
    value: Optional[float],
) -> str:
    if value is None:
        return "New cost"

    return f"{value:+,.2f}%"


def get_top_positive_increase(
    rows: List[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    for row in rows:
        if row["increase"] > 0:
            return row

    return None


def generate_rca(
    previous_total: float,
    current_total: float,
    threshold: float,
    service_rows: List[Dict[str, Any]],
    region_rows: List[Dict[str, Any]],
    account_rows: List[Dict[str, Any]],
) -> Tuple[List[str], List[str], List[str]]:
    findings: List[str] = []
    possible_causes: List[str] = []
    recommended_actions: List[str] = []

    total_difference = current_total - previous_total

    if current_total >= threshold:
        findings.append(
            f"The current completed-day AWS cost of "
            f"{format_currency(current_total)} exceeded the configured "
            f"threshold of {format_currency(threshold)}."
        )

    else:
        findings.append(
            f"The current completed-day AWS cost of "
            f"{format_currency(current_total)} did not exceed the "
            f"configured threshold of {format_currency(threshold)}."
        )

    if total_difference > 0:
        findings.append(
            f"Total AWS cost increased by "
            f"{format_currency(total_difference)} compared with the "
            f"previous completed day."
        )

    elif total_difference < 0:
        findings.append(
            f"Total AWS cost decreased by "
            f"{format_currency(abs(total_difference))} compared with "
            f"the previous completed day."
        )

    else:
        findings.append(
            "No total cost difference was detected between the "
            "two completed days."
        )

    top_service = get_top_positive_increase(
        service_rows
    )

    top_region = get_top_positive_increase(
        region_rows
    )

    top_account = get_top_positive_increase(
        account_rows
    )

    if top_service:
        findings.append(
            f"The largest service-level increase was observed for "
            f"{top_service['name']}. Cost increased from "
            f"{format_currency(top_service['previous'])} to "
            f"{format_currency(top_service['current'])}, representing "
            f"an increase of "
            f"{format_currency(top_service['increase'])} "
            f"({format_percentage(top_service['percentage'])})."
        )

        possible_causes.extend(
            [
                (
                    f"Increased usage, requests, runtime, storage, or "
                    f"data processing for {top_service['name']}."
                ),
                (
                    f"New or modified AWS resources associated with "
                    f"{top_service['name']}."
                ),
                (
                    f"A recent application deployment, scheduled job, "
                    f"scaling event, or unexpected usage spike affecting "
                    f"{top_service['name']}."
                ),
            ]
        )

        recommended_actions.extend(
            [
                (
                    f"Review usage metrics and recent resource changes "
                    f"for {top_service['name']}."
                ),
                (
                    f"Review Cost Explorer usage types and operations "
                    f"associated with {top_service['name']}."
                ),
            ]
        )

    else:
        findings.append(
            "No positive service-level cost increase was identified."
        )

    if top_region:
        findings.append(
            f"The largest regional increase was observed in "
            f"{top_region['name']}, with an increase of "
            f"{format_currency(top_region['increase'])}."
        )

        recommended_actions.append(
            f"Review new resources, scaling events, and data transfer "
            f"activity in {top_region['name']}."
        )

    if top_account:
        findings.append(
            f"The largest linked-account increase was identified in "
            f"account {top_account['name']}, with an increase of "
            f"{format_currency(top_account['increase'])}."
        )

        recommended_actions.append(
            f"Contact the owner of linked AWS account "
            f"{top_account['name']} and validate recent workload or "
            f"deployment changes."
        )

    possible_causes.extend(
        [
            "Unexpected increase in application or API traffic.",
            "Increase in Lambda invocations or execution duration.",
            "Increase in CloudWatch log ingestion or retention.",
            "Unexpected internet or inter-region data transfer.",
            "New EC2, RDS, EKS, NAT Gateway, or other AWS resources.",
            "Scheduled batch workload or Auto Scaling activity.",
            "Idle, oversized, or incorrectly configured resources.",
        ]
    )

    recommended_actions.extend(
        [
            (
                "Review CloudTrail for recent resource creation and "
                "configuration changes."
            ),
            (
                "Review EC2, RDS, Lambda, EKS, S3, NAT Gateway, "
                "CloudWatch, and data-transfer usage trends."
            ),
            (
                "Check for recent application deployments, batch jobs, "
                "and Auto Scaling activity."
            ),
            (
                "Check for idle, oversized, unattached, or unused "
                "AWS resources."
            ),
            (
                "Validate that no unauthorized AWS resources were "
                "provisioned."
            ),
            (
                "Review AWS Budgets and Cost Anomaly Detection alert "
                "coverage."
            ),
            (
                "Validate all automated findings with the DevOps or "
                "application owner before confirming the final RCA."
            ),
        ]
    )

    return findings, possible_causes, recommended_actions


def generate_table_rows(
    rows: List[Dict[str, Any]],
    top_n: int,
) -> str:
    if not rows:
        return (
            '<tr><td colspan="5" class="no-data">'
            "No cost data was returned.</td></tr>"
        )

    output_rows: List[str] = []

    for row in rows[:top_n]:
        if row["increase"] > 0:
            css_class = "cost-up"

        elif row["increase"] < 0:
            css_class = "cost-down"

        else:
            css_class = "cost-neutral"

        output_rows.append(
            "<tr>"
            f"<td>{html.escape(str(row['name']))}</td>"
            f"<td>{format_currency(row['previous'])}</td>"
            f"<td>{format_currency(row['current'])}</td>"
            f'<td class="{css_class}">'
            f"{format_currency(row['increase'])}</td>"
            f"<td>{format_percentage(row['percentage'])}</td>"
            "</tr>"
        )

    return "\n".join(output_rows)


def generate_bullet_list(
    items: List[str],
) -> str:
    if not items:
        return "<li>No items identified.</li>"

    return "\n".join(
        f"<li>{html.escape(item)}</li>"
        for item in items
    )


def generate_html_report(
    account_name: str,
    account_id: str,
    date_ranges: Dict[str, str],
    metric: str,
    threshold: float,
    previous_total: float,
    current_total: float,
    service_rows: List[Dict[str, Any]],
    region_rows: List[Dict[str, Any]],
    account_rows: List[Dict[str, Any]],
    findings: List[str],
    possible_causes: List[str],
    recommended_actions: List[str],
    top_n: int,
    estimated: bool,
) -> str:
    difference = current_total - previous_total

    if previous_total > 0:
        total_percentage: Optional[float] = (
            difference / previous_total
        ) * 100

    elif current_total > 0:
        total_percentage = None

    else:
        total_percentage = 0.0

    if current_total >= threshold:
        status = "Threshold Breached"
        status_class = "critical"

    else:
        status = "Within Threshold"
        status_class = "normal"

    generated_at = datetime.now(
        timezone.utc
    ).strftime("%Y-%m-%d %H:%M:%S UTC")

    service_table = generate_table_rows(
        service_rows,
        top_n,
    )

    region_table = generate_table_rows(
        region_rows,
        top_n,
    )

    account_table = generate_table_rows(
        account_rows,
        top_n,
    )

    findings_html = generate_bullet_list(
        findings
    )

    causes_html = generate_bullet_list(
        possible_causes
    )

    actions_html = generate_bullet_list(
        recommended_actions
    )

    estimated_text = "Yes" if estimated else "No"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta
        name="viewport"
        content="width=device-width, initial-scale=1.0"
    >

    <title>AWS Cost Increase RCA Report</title>

    <style>
        * {{
            box-sizing: border-box;
        }}

        body {{
            margin: 0;
            padding: 24px;
            font-family: Arial, Helvetica, sans-serif;
            color: #172033;
            background: #eef2f7;
        }}

        .container {{
            max-width: 1400px;
            margin: 0 auto;
        }}

        .header {{
            padding: 28px;
            color: white;
            background: linear-gradient(
                135deg,
                #172033,
                #245a92
            );
            border-radius: 14px;
        }}

        .header h1 {{
            margin-top: 0;
        }}

        .status {{
            display: inline-block;
            margin-top: 10px;
            padding: 8px 14px;
            color: white;
            border-radius: 20px;
            font-weight: bold;
        }}

        .critical {{
            background: #c62828;
        }}

        .normal {{
            background: #16823d;
        }}

        .summary-grid {{
            display: grid;
            grid-template-columns:
                repeat(auto-fit, minmax(210px, 1fr));
            gap: 16px;
            margin-top: 20px;
        }}

        .card,
        .section {{
            padding: 20px;
            background: white;
            border-radius: 12px;
            box-shadow:
                0 4px 14px rgba(25, 42, 70, 0.09);
        }}

        .section {{
            margin-top: 20px;
        }}

        .label {{
            color: #65738a;
            font-size: 12px;
            font-weight: bold;
            text-transform: uppercase;
        }}

        .value {{
            margin-top: 8px;
            font-size: 25px;
            font-weight: bold;
        }}

        h2 {{
            color: #1d4f80;
            border-bottom: 2px solid #e6edf5;
            padding-bottom: 10px;
        }}

        table {{
            width: 100%;
            border-collapse: collapse;
        }}

        th {{
            color: white;
            background: #245a92;
            text-align: left;
        }}

        th,
        td {{
            padding: 10px;
            border: 1px solid #d9e2ec;
        }}

        tr:nth-child(even) {{
            background: #f7f9fc;
        }}

        .cost-up {{
            color: #c62828;
            font-weight: bold;
        }}

        .cost-down {{
            color: #16823d;
            font-weight: bold;
        }}

        .cost-neutral {{
            color: #65738a;
        }}

        .no-data {{
            text-align: center;
            color: #65738a;
        }}

        .rca-box {{
            padding: 16px;
            background: #fff8e1;
            border-left: 5px solid #f0a000;
        }}

        .action-box {{
            padding: 16px;
            background: #eef7ff;
            border-left: 5px solid #2474b5;
        }}

        li {{
            margin-bottom: 8px;
            line-height: 1.5;
        }}

        .footer {{
            margin: 22px;
            color: #69768a;
            text-align: center;
        }}
    </style>
</head>

<body>
<div class="container">

    <div class="header">
        <h1>L3 | AWS | Cost Increase RCA Report</h1>

        <p>
            <strong>Affected Account:</strong>
            {html.escape(account_name)}
        </p>

        <p>
            <strong>AWS Account ID:</strong>
            {html.escape(account_id)}
        </p>

        <p>
            <strong>Generated At:</strong>
            {generated_at}
        </p>

        <p>
            <strong>Cost Metric:</strong>
            {html.escape(metric)}
        </p>

        <span class="status {status_class}">
            {status}
        </span>
    </div>

    <div class="summary-grid">

        <div class="card">
            <div class="label">Previous Day Cost</div>

            <div class="value">
                {format_currency(previous_total)}
            </div>

            <div>
                {date_ranges["previous_start"]}
            </div>
        </div>

        <div class="card">
            <div class="label">Current Day Cost</div>

            <div class="value">
                {format_currency(current_total)}
            </div>

            <div>
                {date_ranges["current_start"]}
            </div>
        </div>

        <div class="card">
            <div class="label">Cost Difference</div>

            <div class="value">
                {format_currency(difference)}
            </div>

            <div>
                {format_percentage(total_percentage)}
            </div>
        </div>

        <div class="card">
            <div class="label">Configured Threshold</div>

            <div class="value">
                {format_currency(threshold)}
            </div>
        </div>

    </div>

    <div class="section">
        <h2>Cost Increase by AWS Service</h2>

        <table>
            <thead>
                <tr>
                    <th>Service</th>
                    <th>Previous Cost</th>
                    <th>Current Cost</th>
                    <th>Difference</th>
                    <th>Change</th>
                </tr>
            </thead>

            <tbody>
                {service_table}
            </tbody>
        </table>
    </div>

    <div class="section">
        <h2>Cost Increase by AWS Region</h2>

        <table>
            <thead>
                <tr>
                    <th>Region</th>
                    <th>Previous Cost</th>
                    <th>Current Cost</th>
                    <th>Difference</th>
                    <th>Change</th>
                </tr>
            </thead>

            <tbody>
                {region_table}
            </tbody>
        </table>
    </div>

    <div class="section">
        <h2>Cost Increase by Linked AWS Account</h2>

        <table>
            <thead>
                <tr>
                    <th>Linked Account</th>
                    <th>Previous Cost</th>
                    <th>Current Cost</th>
                    <th>Difference</th>
                    <th>Change</th>
                </tr>
            </thead>

            <tbody>
                {account_table}
            </tbody>
        </table>
    </div>

    <div class="section">
        <h2>Automated RCA Findings</h2>

        <div class="rca-box">
            <ul>
                {findings_html}
            </ul>
        </div>
    </div>

    <div class="section">
        <h2>Potential Contributing Factors</h2>

        <div class="rca-box">
            <ul>
                {causes_html}
            </ul>
        </div>
    </div>

    <div class="section">
        <h2>Recommended Actions</h2>

        <div class="action-box">
            <ul>
                {actions_html}
            </ul>
        </div>
    </div>

    <div class="section">
        <h2>Report Notes</h2>

        <p>
            <strong>Previous comparison date:</strong>
            {date_ranges["previous_start"]}
        </p>

        <p>
            <strong>Current comparison date:</strong>
            {date_ranges["current_start"]}
        </p>

        <p>
            <strong>AWS marked the data as estimated:</strong>
            {estimated_text}
        </p>

        <p>
            The report compares the last two completed UTC calendar
            days. The automated RCA must be validated against AWS
            service metrics, CloudTrail events, deployments, scaling
            events, and application workload activity before the final
            root cause is confirmed.
        </p>
    </div>

    <div class="footer">
        Generated automatically using AWS Cost Explorer API.
    </div>

</div>
</body>
</html>
"""


def main() -> int:
    args = parse_arguments()

    if args.threshold < 0:
        print(
            "ERROR: --threshold must be zero or greater."
        )
        return 1

    if args.top < 1:
        print(
            "ERROR: --top must be at least 1."
        )
        return 1

    date_ranges = calculate_date_ranges()

    try:
        session = create_aws_session(
            args.profile
        )

        identity = get_aws_identity(
            session
        )

        ce_client = session.client(
            "ce",
            region_name="us-east-1",
        )

        print(
            "Retrieving AWS Cost Explorer data..."
        )

        print(
            f"Previous day: "
            f"{date_ranges['previous_start']}"
        )

        print(
            f"Current day : "
            f"{date_ranges['current_start']}"
        )

        previous_total_data, estimated_1 = (
            query_cost_explorer(
                ce_client=ce_client,
                start_date=date_ranges[
                    "previous_start"
                ],
                end_date=date_ranges[
                    "previous_end"
                ],
                metric=args.metric,
                linked_account_id=(
                    args.linked_account_id
                ),
            )
        )

        current_total_data, estimated_2 = (
            query_cost_explorer(
                ce_client=ce_client,
                start_date=date_ranges[
                    "current_start"
                ],
                end_date=date_ranges[
                    "current_end"
                ],
                metric=args.metric,
                linked_account_id=(
                    args.linked_account_id
                ),
            )
        )

        previous_total = previous_total_data.get(
            "TOTAL",
            0.0,
        )

        current_total = current_total_data.get(
            "TOTAL",
            0.0,
        )

        categorized_results: Dict[
            str,
            List[Dict[str, Any]],
        ] = {}

        estimated_flags = [
            estimated_1,
            estimated_2,
        ]

        for report_name, dimension in DIMENSIONS.items():
            print(
                f"Retrieving cost breakdown by "
                f"{report_name}..."
            )

            previous_data, previous_estimated = (
                query_cost_explorer(
                    ce_client=ce_client,
                    start_date=date_ranges[
                        "previous_start"
                    ],
                    end_date=date_ranges[
                        "previous_end"
                    ],
                    metric=args.metric,
                    dimension=dimension,
                    linked_account_id=(
                        args.linked_account_id
                    ),
                )
            )

            current_data, current_estimated = (
                query_cost_explorer(
                    ce_client=ce_client,
                    start_date=date_ranges[
                        "current_start"
                    ],
                    end_date=date_ranges[
                        "current_end"
                    ],
                    metric=args.metric,
                    dimension=dimension,
                    linked_account_id=(
                        args.linked_account_id
                    ),
                )
            )

            categorized_results[report_name] = (
                compare_costs(
                    previous=previous_data,
                    current=current_data,
                )
            )

            estimated_flags.extend(
                [
                    previous_estimated,
                    current_estimated,
                ]
            )

        service_rows = (
            categorized_results["service"]
        )

        region_rows = (
            categorized_results["region"]
        )

        account_rows = (
            categorized_results["account"]
        )

        (
            findings,
            possible_causes,
            recommended_actions,
        ) = generate_rca(
            previous_total=previous_total,
            current_total=current_total,
            threshold=args.threshold,
            service_rows=service_rows,
            region_rows=region_rows,
            account_rows=account_rows,
        )

        displayed_account_id = (
            args.linked_account_id
            or identity.get(
                "account",
                "Unknown",
            )
        )

        report = generate_html_report(
            account_name=args.account_name,
            account_id=displayed_account_id,
            date_ranges=date_ranges,
            metric=args.metric,
            threshold=args.threshold,
            previous_total=previous_total,
            current_total=current_total,
            service_rows=service_rows,
            region_rows=region_rows,
            account_rows=account_rows,
            findings=findings,
            possible_causes=possible_causes,
            recommended_actions=recommended_actions,
            top_n=args.top,
            estimated=any(estimated_flags),
        )

        output_path = (
            Path(args.output)
            .expanduser()
            .resolve()
        )

        output_path.write_text(
            report,
            encoding="utf-8",
        )

        print()
        print(
            "AWS Cost RCA report generated successfully."
        )

        print(
            f"Previous cost : "
            f"{format_currency(previous_total)}"
        )

        print(
            f"Current cost  : "
            f"{format_currency(current_total)}"
        )

        print(
            f"Difference    : "
            f"{format_currency(current_total - previous_total)}"
        )

        print(
            f"HTML report   : {output_path}"
        )

        return 0

    except ProfileNotFound as error:
        print(
            f"ERROR: AWS profile was not found: "
            f"{error}"
        )

    except NoCredentialsError:
        print(
            "ERROR: AWS credentials were not found. "
            "Configure AWS CLI credentials, log in through AWS SSO, "
            "attach an IAM role, or provide --profile."
        )

    except ClientError as error:
        error_code = (
            error.response
            .get("Error", {})
            .get("Code", "Unknown")
        )

        error_message = (
            error.response
            .get("Error", {})
            .get("Message", str(error))
        )

        print(
            f"AWS API ERROR [{error_code}]: "
            f"{error_message}"
        )

        if error_code in {
            "AccessDenied",
            "AccessDeniedException",
            "UnauthorizedOperation",
        }:
            print(
                "Required IAM permission: "
                "ce:GetCostAndUsage"
            )

    except BotoCoreError as error:
        print(
            f"AWS SDK ERROR: {error}"
        )

    except OSError as error:
        print(
            f"FILE ERROR: {error}"
        )

    except Exception as error:
        print(
            f"UNEXPECTED ERROR: "
            f"{type(error).__name__}: {error}"
        )

    return 1


if __name__ == "__main__":
    sys.exit(main())