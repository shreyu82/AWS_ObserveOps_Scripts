#!/usr/bin/env python3
"""
AWS Daily and Monthly Billing Automation

Features:
- Daily AWS cost summary
- Month-to-date AWS cost summary
- Day-over-day comparison
- Seven-day average comparison
- Previous-month same-period comparison
- Service, account, region, and usage-type cost breakdowns
- Configurable cost-spike detection
- Automatic RCA observations
- HTML report
- CSV reports
- Optional S3 upload
- Optional SES email with CSV attachments
- Local execution and AWS Lambda support

Examples:
    python aws_billing_automation.py --report-type daily
    python aws_billing_automation.py --report-type monthly
    python aws_billing_automation.py --report-type daily --profile production
    python aws_billing_automation.py --report-type daily --no-email
    python aws_billing_automation.py --report-type daily --output aws_billing.html

Notes:
- Cost Explorer is a global service. The client is created in us-east-1.
- Cost Explorer dates use YYYY-MM-DD.
- The TimePeriod end date is exclusive.
"""

from __future__ import annotations

import argparse
import csv
import html
import json
import logging
import math
import mimetypes
import os
import sys
import traceback

from calendar import monthrange
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path
from statistics import mean
from typing import Any, Dict, List, Optional, Tuple
from zoneinfo import ZoneInfo

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, ProfileNotFound


# =============================================================================
# CONFIGURATION
# =============================================================================

CONFIG = {
    # Cost metric:
    # UNBLENDED_COST, NET_UNBLENDED_COST, AMORTIZED_COST,
    # NET_AMORTIZED_COST, BLENDED_COST
    "cost_metric": os.getenv("COST_METRIC", "NET_UNBLENDED_COST"),

    "currency": os.getenv("CURRENCY", "USD"),
    "report_timezone": os.getenv("REPORT_TIMEZONE", "Asia/Kolkata"),

    # Number of highest-cost records displayed in each section
    "top_results": int(os.getenv("TOP_RESULTS", "15")),

    # Cost-spike thresholds
    "daily_percentage_threshold": float(
        os.getenv("DAILY_PERCENTAGE_THRESHOLD", "20")
    ),
    "daily_absolute_threshold": float(
        os.getenv("DAILY_ABSOLUTE_THRESHOLD", "100")
    ),
    "service_percentage_threshold": float(
        os.getenv("SERVICE_PERCENTAGE_THRESHOLD", "30")
    ),
    "service_absolute_threshold": float(
        os.getenv("SERVICE_ABSOLUTE_THRESHOLD", "25")
    ),
    "critical_increase_threshold": float(
        os.getenv("CRITICAL_INCREASE_THRESHOLD", "500")
    ),

    # Budget is optional. Use 0 to disable budget-percentage calculations.
    "monthly_budget": float(os.getenv("MONTHLY_BUDGET", "0")),

    # Email configuration
    "enable_email": os.getenv("ENABLE_EMAIL", "false").lower() == "true",
    "ses_region": os.getenv("SES_REGION", "us-east-1"),
    "sender_email": os.getenv("SENDER_EMAIL", ""),
    "recipient_emails": [
        item.strip()
        for item in os.getenv("RECIPIENT_EMAILS", "").split(",")
        if item.strip()
    ],

    # S3 configuration
    "enable_s3": os.getenv("ENABLE_S3", "false").lower() == "true",
    "s3_bucket": os.getenv("S3_BUCKET", ""),
    "s3_prefix": os.getenv("S3_PREFIX", "aws-billing-reports"),

    # If true, exclude tax, credits, refunds and support from primary analysis.
    # By default, nothing is excluded.
    "exclude_charge_types": [
        item.strip()
        for item in os.getenv("EXCLUDE_CHARGE_TYPES", "").split(",")
        if item.strip()
    ],

    # Comma-separated linked account IDs
    "include_accounts": [
        item.strip()
        for item in os.getenv("INCLUDE_ACCOUNTS", "").split(",")
        if item.strip()
    ],
    "exclude_accounts": [
        item.strip()
        for item in os.getenv("EXCLUDE_ACCOUNTS", "").split(",")
        if item.strip()
    ],
}


METRIC_MAP = {
    "UNBLENDED_COST": "UnblendedCost",
    "NET_UNBLENDED_COST": "NetUnblendedCost",
    "AMORTIZED_COST": "AmortizedCost",
    "NET_AMORTIZED_COST": "NetAmortizedCost",
    "BLENDED_COST": "BlendedCost",
}

AWS_RETRY_CONFIG = Config(
    retries={
        "max_attempts": 10,
        "mode": "adaptive",
    },
    connect_timeout=10,
    read_timeout=60,
)

LOGGER = logging.getLogger("aws-billing-automation")


# =============================================================================
# DATA CLASSES
# =============================================================================

@dataclass
class DateRanges:
    today: date
    yesterday: date
    previous_day: date

    daily_start: date
    daily_end: date

    baseline_start: date
    baseline_end: date

    mtd_start: date
    mtd_end: date

    previous_month_start: date
    previous_month_same_period_end: date

    previous_full_month_start: date
    previous_full_month_end: date


@dataclass
class CostComparison:
    current: float
    previous: float
    difference: float
    percentage: Optional[float]
    status: str


# =============================================================================
# LOGGING AND GENERAL HELPERS
# =============================================================================

def configure_logging(verbose: bool = False) -> None:
    level = logging.DEBUG if verbose else logging.INFO

    logging.basicConfig(
        level=level,
        format="%(asctime)s | %(levelname)-8s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


def money(value: float, currency: str = "USD") -> str:
    if value is None or not math.isfinite(value):
        value = 0.0

    symbols = {
        "USD": "$",
        "INR": "INR ",
        "EUR": "EUR ",
        "GBP": "GBP ",
    }

    symbol = symbols.get(currency.upper(), f"{currency.upper()} ")
    return f"{symbol}{value:,.2f}"


def percentage_text(value: Optional[float]) -> str:
    if value is None:
        return "N/A"

    sign = "+" if value > 0 else ""
    return f"{sign}{value:,.2f}%"


def safe_float(value: Any) -> float:
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


def parse_json_env(name: str, default: Any) -> Any:
    value = os.getenv(name)

    if not value:
        return default

    try:
        return json.loads(value)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"Environment variable {name} contains invalid JSON: {exc}"
        ) from exc


def ensure_output_directory(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)


def previous_month(input_date: date) -> Tuple[int, int]:
    if input_date.month == 1:
        return input_date.year - 1, 12

    return input_date.year, input_date.month - 1


# =============================================================================
# DATE CALCULATIONS
# =============================================================================

def calculate_date_ranges(
    timezone_name: str,
    as_of: Optional[date] = None,
) -> DateRanges:
    """
    Cost Explorer billing data is normally delayed.

    The script treats the previous calendar day as the latest complete day.

    If today is 2026-08-19:
      daily period: 2026-08-18 to 2026-08-19
      previous day: 2026-08-17 to 2026-08-18
      MTD: 2026-08-01 to 2026-08-19
      previous same period: 2026-07-01 to 2026-07-19

    End dates are exclusive.
    """
    if as_of:
        today = as_of
    else:
        today = datetime.now(ZoneInfo(timezone_name)).date()

    yesterday = today - timedelta(days=1)
    previous_day_value = today - timedelta(days=2)

    mtd_start = today.replace(day=1)

    previous_year, previous_month_number = previous_month(today)
    previous_month_start = date(previous_year, previous_month_number, 1)

    previous_month_days = monthrange(
        previous_year,
        previous_month_number,
    )[1]

    # If yesterday is the 18th, compare against previous month's days 1-18.
    # The exclusive end date is day 19.
    comparable_day_count = (today - mtd_start).days
    comparable_day_count = min(comparable_day_count, previous_month_days)

    previous_same_period_end = (
        previous_month_start + timedelta(days=comparable_day_count)
    )

    previous_full_month_end = mtd_start

    # Seven calendar days before yesterday.
    baseline_start = yesterday - timedelta(days=7)
    baseline_end = yesterday

    return DateRanges(
        today=today,
        yesterday=yesterday,
        previous_day=previous_day_value,
        daily_start=yesterday,
        daily_end=today,
        baseline_start=baseline_start,
        baseline_end=baseline_end,
        mtd_start=mtd_start,
        mtd_end=today,
        previous_month_start=previous_month_start,
        previous_month_same_period_end=previous_same_period_end,
        previous_full_month_start=previous_month_start,
        previous_full_month_end=previous_full_month_end,
    )


# =============================================================================
# AWS SESSION AND CLIENTS
# =============================================================================

def create_session(
    profile_name: Optional[str] = None,
    region_name: Optional[str] = None,
) -> boto3.Session:
    if profile_name:
        LOGGER.info("Using AWS profile: %s", profile_name)
        return boto3.Session(
            profile_name=profile_name,
            region_name=region_name,
        )

    return boto3.Session(region_name=region_name)


def create_clients(session: boto3.Session) -> Dict[str, Any]:
    return {
        "ce": session.client(
            "ce",
            region_name="us-east-1",
            config=AWS_RETRY_CONFIG,
        ),
        "organizations": session.client(
            "organizations",
            region_name="us-east-1",
            config=AWS_RETRY_CONFIG,
        ),
        "sts": session.client(
            "sts",
            config=AWS_RETRY_CONFIG,
        ),
        "s3": session.client(
            "s3",
            config=AWS_RETRY_CONFIG,
        ),
        "ses": session.client(
            "ses",
            region_name=CONFIG["ses_region"],
            config=AWS_RETRY_CONFIG,
        ),
    }


def get_caller_identity(sts_client: Any) -> Dict[str, str]:
    response = sts_client.get_caller_identity()

    return {
        "Account": response.get("Account", "Unknown"),
        "Arn": response.get("Arn", "Unknown"),
        "UserId": response.get("UserId", "Unknown"),
    }


# =============================================================================
# COST EXPLORER FILTERS
# =============================================================================

def build_cost_filter() -> Optional[Dict[str, Any]]:
    conditions: List[Dict[str, Any]] = []

    if CONFIG["include_accounts"]:
        conditions.append(
            {
                "Dimensions": {
                    "Key": "LINKED_ACCOUNT",
                    "Values": CONFIG["include_accounts"],
                }
            }
        )

    if CONFIG["exclude_accounts"]:
        conditions.append(
            {
                "Not": {
                    "Dimensions": {
                        "Key": "LINKED_ACCOUNT",
                        "Values": CONFIG["exclude_accounts"],
                    }
                }
            }
        )

    if CONFIG["exclude_charge_types"]:
        conditions.append(
            {
                "Not": {
                    "Dimensions": {
                        "Key": "RECORD_TYPE",
                        "Values": CONFIG["exclude_charge_types"],
                    }
                }
            }
        )

    if not conditions:
        return None

    if len(conditions) == 1:
        return conditions[0]

    return {"And": conditions}


def merge_filters(
    base_filter: Optional[Dict[str, Any]],
    additional_filter: Optional[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    if base_filter and additional_filter:
        return {"And": [base_filter, additional_filter]}

    return base_filter or additional_filter


# =============================================================================
# COST EXPLORER API FUNCTIONS
# =============================================================================

def metric_name() -> str:
    configured = CONFIG["cost_metric"].upper()

    if configured not in METRIC_MAP:
        raise ValueError(
            f"Unsupported COST_METRIC: {configured}. "
            f"Supported values: {', '.join(METRIC_MAP)}"
        )

    return METRIC_MAP[configured]


def execute_cost_query(
    ce_client: Any,
    start_date: date,
    end_date: date,
    granularity: str,
    group_by: Optional[List[Dict[str, str]]] = None,
    additional_filter: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    if end_date <= start_date:
        LOGGER.warning(
            "Skipping invalid or empty date range: %s to %s",
            start_date,
            end_date,
        )
        return []

    request: Dict[str, Any] = {
        "TimePeriod": {
            "Start": start_date.isoformat(),
            "End": end_date.isoformat(),
        },
        "Granularity": granularity,
        "Metrics": [metric_name()],
    }

    combined_filter = merge_filters(
        build_cost_filter(),
        additional_filter,
    )

    if combined_filter:
        request["Filter"] = combined_filter

    if group_by:
        request["GroupBy"] = group_by

    results: List[Dict[str, Any]] = []
    next_page_token: Optional[str] = None

    while True:
        if next_page_token:
            request["NextPageToken"] = next_page_token

        LOGGER.debug("Cost Explorer request: %s", json.dumps(request, default=str))

        response = ce_client.get_cost_and_usage(**request)
        results.extend(response.get("ResultsByTime", []))

        next_page_token = response.get("NextPageToken")

        if not next_page_token:
            break

    return results


def get_total_cost(
    ce_client: Any,
    start_date: date,
    end_date: date,
    granularity: str = "DAILY",
    additional_filter: Optional[Dict[str, Any]] = None,
) -> float:
    results = execute_cost_query(
        ce_client=ce_client,
        start_date=start_date,
        end_date=end_date,
        granularity=granularity,
        additional_filter=additional_filter,
    )

    total = 0.0
    metric = metric_name()

    for result in results:
        total_data = result.get("Total", {}).get(metric, {})
        total += safe_float(total_data.get("Amount"))

    return total


def get_daily_cost_trend(
    ce_client: Any,
    start_date: date,
    end_date: date,
) -> List[Dict[str, Any]]:
    results = execute_cost_query(
        ce_client=ce_client,
        start_date=start_date,
        end_date=end_date,
        granularity="DAILY",
    )

    records = []
    metric = metric_name()

    for result in results:
        start = result.get("TimePeriod", {}).get("Start", "")
        amount = safe_float(
            result.get("Total", {}).get(metric, {}).get("Amount")
        )

        records.append(
            {
                "date": start,
                "cost": amount,
                "estimated": result.get("Estimated", False),
            }
        )

    return sorted(records, key=lambda row: row["date"])


def get_grouped_cost(
    ce_client: Any,
    start_date: date,
    end_date: date,
    dimensions: List[str],
    granularity: str = "DAILY",
    additional_filter: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    if not dimensions:
        raise ValueError("At least one dimension is required.")

    if len(dimensions) > 2:
        raise ValueError(
            "Cost Explorer permits a maximum of two GroupBy definitions."
        )

    group_by = [
        {
            "Type": "DIMENSION",
            "Key": dimension,
        }
        for dimension in dimensions
    ]

    results = execute_cost_query(
        ce_client=ce_client,
        start_date=start_date,
        end_date=end_date,
        granularity=granularity,
        group_by=group_by,
        additional_filter=additional_filter,
    )

    aggregation: Dict[Tuple[str, ...], float] = {}
    metric = metric_name()

    for result in results:
        for group in result.get("Groups", []):
            keys = tuple(group.get("Keys", []))

            while len(keys) < len(dimensions):
                keys = keys + ("Unknown",)

            amount = safe_float(
                group.get("Metrics", {})
                .get(metric, {})
                .get("Amount")
            )

            aggregation[keys] = aggregation.get(keys, 0.0) + amount

    records: List[Dict[str, Any]] = []

    for keys, amount in aggregation.items():
        row = {
            dimension.lower(): keys[index] or "No value"
            for index, dimension in enumerate(dimensions)
        }
        row["cost"] = amount
        records.append(row)

    return sorted(
        records,
        key=lambda row: row["cost"],
        reverse=True,
    )


def get_grouped_period_comparison(
    ce_client: Any,
    current_start: date,
    current_end: date,
    previous_start: date,
    previous_end: date,
    dimension: str,
) -> List[Dict[str, Any]]:
    current_records = get_grouped_cost(
        ce_client,
        current_start,
        current_end,
        [dimension],
    )

    previous_records = get_grouped_cost(
        ce_client,
        previous_start,
        previous_end,
        [dimension],
    )

    key_name = dimension.lower()

    current_map = {
        row[key_name]: row["cost"]
        for row in current_records
    }

    previous_map = {
        row[key_name]: row["cost"]
        for row in previous_records
    }

    all_keys = set(current_map) | set(previous_map)
    comparisons = []

    for key in all_keys:
        current = current_map.get(key, 0.0)
        previous = previous_map.get(key, 0.0)
        difference = current - previous
        percent = calculate_percentage_change(current, previous)

        comparisons.append(
            {
                key_name: key,
                "current_cost": current,
                "previous_cost": previous,
                "difference": difference,
                "percentage_change": percent,
            }
        )

    return sorted(
        comparisons,
        key=lambda row: row["difference"],
        reverse=True,
    )


# =============================================================================
# AWS ACCOUNT MAPPING
# =============================================================================

def get_organization_accounts(
    organizations_client: Any,
) -> Dict[str, str]:
    account_mapping: Dict[str, str] = {}

    try:
        paginator = organizations_client.get_paginator("list_accounts")

        for page in paginator.paginate():
            for account in page.get("Accounts", []):
                account_id = account.get("Id")
                account_name = account.get("Name")

                if account_id:
                    account_mapping[account_id] = account_name or account_id

    except ClientError as exc:
        error_code = exc.response.get("Error", {}).get("Code", "")

        if error_code in {
            "AWSOrganizationsNotInUseException",
            "AccessDeniedException",
        }:
            LOGGER.warning(
                "Unable to retrieve AWS Organizations account names: %s",
                exc,
            )
        else:
            raise

    return account_mapping


def apply_account_names(
    records: List[Dict[str, Any]],
    account_mapping: Dict[str, str],
    account_key: str = "linked_account",
) -> List[Dict[str, Any]]:
    for row in records:
        account_id = row.get(account_key, "Unknown")
        row["account_name"] = account_mapping.get(
            account_id,
            account_id,
        )

    return records


# =============================================================================
# COMPARISON AND SPIKE DETECTION
# =============================================================================

def calculate_percentage_change(
    current: float,
    previous: float,
) -> Optional[float]:
    if previous == 0:
        if current == 0:
            return 0.0

        return None

    return ((current - previous) / abs(previous)) * 100


def determine_status(
    difference: float,
    percentage: Optional[float],
) -> str:
    if difference >= CONFIG["critical_increase_threshold"]:
        return "CRITICAL"

    percentage_breached = (
        percentage is not None
        and percentage >= CONFIG["daily_percentage_threshold"]
    )

    absolute_breached = (
        difference >= CONFIG["daily_absolute_threshold"]
    )

    if percentage_breached and absolute_breached:
        return "HIGH"

    if percentage_breached or absolute_breached:
        return "WARNING"

    if difference < 0:
        return "DECREASED"

    return "NORMAL"


def compare_costs(
    current: float,
    previous: float,
) -> CostComparison:
    difference = current - previous
    percentage = calculate_percentage_change(current, previous)

    return CostComparison(
        current=current,
        previous=previous,
        difference=difference,
        percentage=percentage,
        status=determine_status(difference, percentage),
    )


def detect_service_spikes(
    service_comparison: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    spikes = []

    for row in service_comparison:
        difference = row["difference"]
        percent = row["percentage_change"]

        percent_breached = (
            percent is not None
            and percent >= CONFIG["service_percentage_threshold"]
        )
        absolute_breached = (
            difference >= CONFIG["service_absolute_threshold"]
        )

        # Require both conditions to reduce false alarms.
        if difference > 0 and percent_breached and absolute_breached:
            row_copy = dict(row)
            row_copy["severity"] = determine_status(
                difference,
                percent,
            )
            spikes.append(row_copy)

    return sorted(
        spikes,
        key=lambda row: row["difference"],
        reverse=True,
    )


def determine_overall_status(
    daily_comparison: CostComparison,
    forecast: float,
) -> str:
    status = daily_comparison.status

    budget = CONFIG["monthly_budget"]

    if budget > 0 and forecast > budget:
        return "CRITICAL"

    return status


# =============================================================================
# FORECAST AND RCA
# =============================================================================

def calculate_month_end_projection(
    mtd_cost: float,
    ranges: DateRanges,
) -> float:
    completed_days = (ranges.mtd_end - ranges.mtd_start).days

    if completed_days <= 0:
        return 0.0

    days_in_month = monthrange(
        ranges.today.year,
        ranges.today.month,
    )[1]

    daily_average = mtd_cost / completed_days
    return daily_average * days_in_month


def get_budget_metrics(
    mtd_cost: float,
    forecast: float,
) -> Dict[str, Any]:
    budget = CONFIG["monthly_budget"]

    if budget <= 0:
        return {
            "budget": 0.0,
            "mtd_utilization": None,
            "forecast_utilization": None,
            "remaining": None,
        }

    return {
        "budget": budget,
        "mtd_utilization": (mtd_cost / budget) * 100,
        "forecast_utilization": (forecast / budget) * 100,
        "remaining": budget - mtd_cost,
    }


def get_service_recommendation(service_name: str) -> str:
    service = service_name.lower()

    recommendations = [
        (
            ["cloudwatch"],
            "Review log-ingestion volume, verbose/debug logging, custom metrics, "
            "dashboard usage, log retention and recently added log sources."
        ),
        (
            ["ec2", "elastic compute"],
            "Review newly launched or resized instances, instance running hours, "
            "EBS usage, NAT Gateway traffic, Elastic IPs and data transfer."
        ),
        (
            ["rds", "relational database"],
            "Review DB instance class changes, additional instances, storage growth, "
            "backup retention, I/O usage and Multi-AZ configuration."
        ),
        (
            ["lambda"],
            "Review invocation volume, duration, configured memory, concurrency, "
            "timeouts and recent application deployments."
        ),
        (
            ["s3", "simple storage"],
            "Review storage growth, request volume, lifecycle policies, "
            "replication and internet or cross-region data transfer."
        ),
        (
            ["dynamodb"],
            "Review read/write capacity, on-demand request growth, backups, "
            "global tables and data export operations."
        ),
        (
            ["elastic kubernetes", "eks"],
            "Review worker-node scaling, Fargate usage, load balancers, "
            "EBS volumes, NAT Gateway traffic and control-plane charges."
        ),
        (
            ["data transfer"],
            "Review cross-AZ, cross-region and internet data-transfer volume, "
            "including NAT Gateway and load-balancer traffic."
        ),
        (
            ["elastic load balancing", "elb"],
            "Review newly created load balancers, processed bytes, LCUs, "
            "request growth and unused load balancers."
        ),
    ]

    for keywords, recommendation in recommendations:
        if any(keyword in service for keyword in keywords):
            return recommendation

    return (
        "Review the service's usage type, operation, region, linked account, "
        "recent deployments and resource-level cost information."
    )


def build_rca_findings(
    daily_comparison: CostComparison,
    service_comparison: List[Dict[str, Any]],
    account_comparison: List[Dict[str, Any]],
    region_comparison: List[Dict[str, Any]],
    usage_type_comparison: List[Dict[str, Any]],
) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []

    if daily_comparison.difference <= 0:
        findings.append(
            {
                "severity": "NORMAL",
                "title": "No daily cost increase detected",
                "observation": (
                    f"Daily cost changed by "
                    f"{money(daily_comparison.difference, CONFIG['currency'])}."
                ),
                "recommendation": (
                    "Continue regular monitoring and review the monthly forecast."
                ),
            }
        )
        return findings

    top_service = next(
        (row for row in service_comparison if row["difference"] > 0),
        None,
    )
    top_account = next(
        (row for row in account_comparison if row["difference"] > 0),
        None,
    )
    top_region = next(
        (row for row in region_comparison if row["difference"] > 0),
        None,
    )
    top_usage = next(
        (row for row in usage_type_comparison if row["difference"] > 0),
        None,
    )

    details = []

    if top_service:
        details.append(
            f"service '{top_service['service']}' increased by "
            f"{money(top_service['difference'], CONFIG['currency'])}"
        )

    if top_account:
        account_display = top_account.get(
            "account_name",
            top_account.get("linked_account", "Unknown"),
        )
        details.append(
            f"account '{account_display}' increased by "
            f"{money(top_account['difference'], CONFIG['currency'])}"
        )

    if top_region:
        details.append(
            f"region '{top_region['region']}' increased by "
            f"{money(top_region['difference'], CONFIG['currency'])}"
        )

    if top_usage:
        details.append(
            f"usage type '{top_usage['usage_type']}' increased by "
            f"{money(top_usage['difference'], CONFIG['currency'])}"
        )

    observation = (
        f"Daily AWS cost increased by "
        f"{money(daily_comparison.difference, CONFIG['currency'])} "
        f"({percentage_text(daily_comparison.percentage)})."
    )

    if details:
        observation += " Main contributors: " + "; ".join(details) + "."

    service_name = (
        top_service["service"]
        if top_service
        else "Unknown service"
    )

    findings.append(
        {
            "severity": daily_comparison.status,
            "title": "Daily AWS cost increase detected",
            "observation": observation,
            "recommendation": get_service_recommendation(service_name),
        }
    )

    for service in detect_service_spikes(service_comparison)[:5]:
        findings.append(
            {
                "severity": service["severity"],
                "title": f"Service cost spike: {service['service']}",
                "observation": (
                    f"Cost increased from "
                    f"{money(service['previous_cost'], CONFIG['currency'])} "
                    f"to {money(service['current_cost'], CONFIG['currency'])}; "
                    f"difference "
                    f"{money(service['difference'], CONFIG['currency'])} "
                    f"({percentage_text(service['percentage_change'])})."
                ),
                "recommendation": get_service_recommendation(
                    service["service"]
                ),
            }
        )

    return findings


# =============================================================================
# CSV GENERATION
# =============================================================================

def write_csv(
    file_path: Path,
    records: List[Dict[str, Any]],
) -> None:
    if not records:
        file_path.write_text(
            "message\nNo data available\n",
            encoding="utf-8",
        )
        return

    fieldnames: List[str] = []

    for record in records:
        for key in record:
            if key not in fieldnames:
                fieldnames.append(key)

    with file_path.open(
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
        writer.writerows(records)


def create_csv_reports(
    output_dir: Path,
    report_date: str,
    daily_trend: List[Dict[str, Any]],
    account_comparison: List[Dict[str, Any]],
    service_comparison: List[Dict[str, Any]],
    region_comparison: List[Dict[str, Any]],
    usage_type_comparison: List[Dict[str, Any]],
) -> List[Path]:
    csv_files = {
        f"aws_daily_trend_{report_date}.csv": daily_trend,
        f"aws_account_cost_{report_date}.csv": account_comparison,
        f"aws_service_cost_{report_date}.csv": service_comparison,
        f"aws_region_cost_{report_date}.csv": region_comparison,
        f"aws_usage_type_cost_{report_date}.csv": usage_type_comparison,
    }

    created_files: List[Path] = []

    for filename, records in csv_files.items():
        file_path = output_dir / filename
        write_csv(file_path, records)
        created_files.append(file_path)

    return created_files


# =============================================================================
# HTML REPORT GENERATION
# =============================================================================

def status_color(status: str) -> str:
    colors = {
        "NORMAL": "#137333",
        "DECREASED": "#137333",
        "WARNING": "#b06000",
        "HIGH": "#c5221f",
        "CRITICAL": "#8b0000",
    }

    return colors.get(status.upper(), "#5f6368")


def html_value(value: Any) -> str:
    return html.escape(str(value if value is not None else ""))


def build_comparison_table(
    rows: List[Dict[str, Any]],
    name_key: str,
    display_name: str,
    top_results: int,
) -> str:
    if not rows:
        return "<p>No billing data was returned for this section.</p>"

    body_rows = []

    for row in rows[:top_results]:
        current = row.get("current_cost", 0.0)
        previous = row.get("previous_cost", 0.0)
        difference = row.get("difference", 0.0)
        percent = row.get("percentage_change")
        status = determine_status(difference, percent)

        name = row.get(name_key, "Unknown")

        if name_key == "linked_account":
            account_name = row.get("account_name")
            if account_name and account_name != name:
                name = f"{account_name} ({name})"

        body_rows.append(
            f"""
            <tr>
                <td>{html_value(name)}</td>
                <td class="number">
                    {money(current, CONFIG["currency"])}
                </td>
                <td class="number">
                    {money(previous, CONFIG["currency"])}
                </td>
                <td class="number">
                    {money(difference, CONFIG["currency"])}
                </td>
                <td class="number">
                    {percentage_text(percent)}
                </td>
                <td>
                    <span class="status"
                          style="background:{status_color(status)}">
                        {html_value(status)}
                    </span>
                </td>
            </tr>
            """
        )

    return f"""
    <table>
        <thead>
            <tr>
                <th>{html_value(display_name)}</th>
                <th>Current Cost</th>
                <th>Previous Cost</th>
                <th>Difference</th>
                <th>Change</th>
                <th>Status</th>
            </tr>
        </thead>
        <tbody>
            {''.join(body_rows)}
        </tbody>
    </table>
    """


def build_daily_trend_table(
    daily_trend: List[Dict[str, Any]],
) -> str:
    if not daily_trend:
        return "<p>No daily trend data was returned.</p>"

    rows = []
    previous_cost: Optional[float] = None

    for record in daily_trend:
        current = record["cost"]

        if previous_cost is None:
            difference = 0.0
            percent = None
            status = "NORMAL"
        else:
            difference = current - previous_cost
            percent = calculate_percentage_change(current, previous_cost)
            status = determine_status(difference, percent)

        rows.append(
            f"""
            <tr>
                <td>{html_value(record["date"])}</td>
                <td class="number">
                    {money(current, CONFIG["currency"])}
                </td>
                <td class="number">
                    {money(difference, CONFIG["currency"])}
                </td>
                <td class="number">{percentage_text(percent)}</td>
                <td>{'Yes' if record.get('estimated') else 'No'}</td>
                <td>
                    <span class="status"
                          style="background:{status_color(status)}">
                        {status}
                    </span>
                </td>
            </tr>
            """
        )

        previous_cost = current

    return f"""
    <table>
        <thead>
            <tr>
                <th>Date</th>
                <th>Cost</th>
                <th>Daily Difference</th>
                <th>Change</th>
                <th>Estimated</th>
                <th>Status</th>
            </tr>
        </thead>
        <tbody>
            {''.join(rows)}
        </tbody>
    </table>
    """


def build_rca_html(findings: List[Dict[str, str]]) -> str:
    cards = []

    for finding in findings:
        severity = finding["severity"]

        cards.append(
            f"""
            <div class="finding"
                 style="border-left-color:{status_color(severity)}">
                <div>
                    <span class="status"
                          style="background:{status_color(severity)}">
                        {html_value(severity)}
                    </span>
                    <strong>{html_value(finding["title"])}</strong>
                </div>
                <p>
                    <strong>Observation:</strong>
                    {html_value(finding["observation"])}
                </p>
                <p>
                    <strong>Recommended action:</strong>
                    {html_value(finding["recommendation"])}
                </p>
            </div>
            """
        )

    return "".join(cards)


def generate_html_report(
    identity: Dict[str, str],
    ranges: DateRanges,
    generated_at: datetime,
    report_type: str,
    daily_cost: float,
    previous_day_cost: float,
    baseline_average: float,
    mtd_cost: float,
    previous_same_period_cost: float,
    previous_full_month_cost: float,
    month_end_projection: float,
    budget_metrics: Dict[str, Any],
    daily_comparison: CostComparison,
    baseline_comparison: CostComparison,
    monthly_comparison: CostComparison,
    overall_status: str,
    daily_trend: List[Dict[str, Any]],
    account_comparison: List[Dict[str, Any]],
    service_comparison: List[Dict[str, Any]],
    region_comparison: List[Dict[str, Any]],
    usage_type_comparison: List[Dict[str, Any]],
    rca_findings: List[Dict[str, str]],
) -> str:
    budget = budget_metrics["budget"]

    if budget > 0:
        budget_cards = f"""
        <div class="metric-card">
            <span class="metric-label">Monthly Budget</span>
            <span class="metric-value">
                {money(budget, CONFIG["currency"])}
            </span>
        </div>
        <div class="metric-card">
            <span class="metric-label">MTD Budget Utilization</span>
            <span class="metric-value">
                {percentage_text(budget_metrics["mtd_utilization"])}
            </span>
        </div>
        <div class="metric-card">
            <span class="metric-label">Forecast Utilization</span>
            <span class="metric-value">
                {percentage_text(budget_metrics["forecast_utilization"])}
            </span>
        </div>
        """
    else:
        budget_cards = """
        <div class="metric-card">
            <span class="metric-label">Monthly Budget</span>
            <span class="metric-value">Not configured</span>
        </div>
        """

    return f"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AWS Billing Automation Report</title>

<style>
    body {{
        margin: 0;
        padding: 0;
        background: #f4f7fb;
        color: #202124;
        font-family: Arial, Helvetica, sans-serif;
        font-size: 14px;
    }}

    .container {{
        max-width: 1400px;
        margin: 0 auto;
        padding: 20px;
    }}

    .header {{
        background: linear-gradient(135deg, #14213d, #0073bb);
        color: white;
        padding: 28px;
        border-radius: 12px;
        box-shadow: 0 4px 14px rgba(0, 0, 0, 0.15);
    }}

    .header h1 {{
        margin: 0 0 8px 0;
        font-size: 28px;
    }}

    .header p {{
        margin: 4px 0;
        color: #e8f1ff;
    }}

    .overall-status {{
        display: inline-block;
        margin-top: 12px;
        padding: 8px 14px;
        border-radius: 18px;
        color: white;
        font-weight: bold;
        background: {status_color(overall_status)};
    }}

    .section {{
        background: white;
        margin-top: 20px;
        padding: 20px;
        border-radius: 12px;
        box-shadow: 0 2px 8px rgba(0, 0, 0, 0.08);
    }}

    .section h2 {{
        margin-top: 0;
        color: #14213d;
        border-bottom: 2px solid #edf2f7;
        padding-bottom: 10px;
    }}

    .section-note {{
        color: #5f6368;
        margin-top: -5px;
        margin-bottom: 15px;
    }}

    .metrics {{
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
        gap: 14px;
    }}

    .metric-card {{
        border: 1px solid #dfe5ec;
        border-radius: 10px;
        padding: 16px;
        background: #fbfdff;
    }}

    .metric-label {{
        display: block;
        color: #5f6368;
        font-size: 12px;
        margin-bottom: 8px;
        text-transform: uppercase;
        letter-spacing: 0.4px;
    }}

    .metric-value {{
        display: block;
        color: #14213d;
        font-size: 22px;
        font-weight: bold;
    }}

    table {{
        width: 100%;
        border-collapse: collapse;
        margin-top: 10px;
    }}

    th {{
        background: #14213d;
        color: white;
        padding: 10px;
        text-align: left;
        white-space: nowrap;
    }}

    td {{
        padding: 9px 10px;
        border-bottom: 1px solid #e6eaf0;
        vertical-align: top;
    }}

    tr:nth-child(even) {{
        background: #f8fafc;
    }}

    .number {{
        text-align: right;
        white-space: nowrap;
    }}

    .status {{
        display: inline-block;
        color: white;
        font-size: 11px;
        font-weight: bold;
        border-radius: 12px;
        padding: 4px 8px;
    }}

    .finding {{
        border-left: 5px solid #5f6368;
        background: #f8fafc;
        border-radius: 8px;
        margin: 12px 0;
        padding: 14px;
    }}

    .footer {{
        text-align: center;
        color: #6b7280;
        font-size: 12px;
        padding: 22px;
    }}

    .warning-note {{
        padding: 12px;
        color: #7a4b00;
        background: #fff7e6;
        border: 1px solid #ffd38a;
        border-radius: 8px;
        margin-top: 12px;
    }}
</style>
</head>

<body>
<div class="container">

    <div class="header">
        <h1>AWS Billing Automation Report</h1>
        <p>
            Report type: {html_value(report_type.upper())}
        </p>
        <p>
            Billing account: {html_value(identity["Account"])}
        </p>
        <p>
            Report generated:
            {html_value(generated_at.strftime("%d-%b-%Y %I:%M:%S %p %Z"))}
        </p>
        <p>
            Cost metric: {html_value(metric_name())}
        </p>
        <p>
            Latest analyzed billing date:
            {html_value(ranges.yesterday.isoformat())}
        </p>
        <span class="overall-status">
            Overall Status: {html_value(overall_status)}
        </span>
    </div>

    <div class="section">
        <h2>1. Executive Summary</h2>

        <div class="metrics">
            <div class="metric-card">
                <span class="metric-label">
                    {html_value(ranges.yesterday.isoformat())} Cost
                </span>
                <span class="metric-value">
                    {money(daily_cost, CONFIG["currency"])}
                </span>
            </div>

            <div class="metric-card">
                <span class="metric-label">
                    Previous-Day Cost
                </span>
                <span class="metric-value">
                    {money(previous_day_cost, CONFIG["currency"])}
                </span>
            </div>

            <div class="metric-card">
                <span class="metric-label">
                    Daily Difference
                </span>
                <span class="metric-value">
                    {money(daily_comparison.difference, CONFIG["currency"])}
                </span>
            </div>

            <div class="metric-card">
                <span class="metric-label">Daily Change</span>
                <span class="metric-value">
                    {percentage_text(daily_comparison.percentage)}
                </span>
            </div>

            <div class="metric-card">
                <span class="metric-label">Previous 7-Day Average</span>
                <span class="metric-value">
                    {money(baseline_average, CONFIG["currency"])}
                </span>
            </div>

            <div class="metric-card">
                <span class="metric-label">MTD Cost</span>
                <span class="metric-value">
                    {money(mtd_cost, CONFIG["currency"])}
                </span>
            </div>

            <div class="metric-card">
                <span class="metric-label">
                    Previous Month Same Period
                </span>
                <span class="metric-value">
                    {money(previous_same_period_cost, CONFIG["currency"])}
                </span>
            </div>

            <div class="metric-card">
                <span class="metric-label">MTD Change</span>
                <span class="metric-value">
                    {percentage_text(monthly_comparison.percentage)}
                </span>
            </div>

            <div class="metric-card">
                <span class="metric-label">
                    Previous Full Month
                </span>
                <span class="metric-value">
                    {money(previous_full_month_cost, CONFIG["currency"])}
                </span>
            </div>

            <div class="metric-card">
                <span class="metric-label">
                    Projected Month-End
                </span>
                <span class="metric-value">
                    {money(month_end_projection, CONFIG["currency"])}
                </span>
            </div>

            {budget_cards}
        </div>

        <div class="warning-note">
            Billing data may be delayed or updated by AWS after this report
            is generated. The latest day can contain estimated or incomplete
            charges.
        </div>
    </div>

    <div class="section">
        <h2>2. Automatic Cost-Spike RCA</h2>
        {build_rca_html(rca_findings)}
    </div>

    <div class="section">
        <h2>3. Daily Cost Trend</h2>
        <p class="section-note">
            Daily cost history used for trend and baseline analysis.
        </p>
        {build_daily_trend_table(daily_trend)}
    </div>

    <div class="section">
        <h2>4. Cost by AWS Account</h2>
        {build_comparison_table(
            account_comparison,
            "linked_account",
            "AWS Account",
            CONFIG["top_results"],
        )}
    </div>

    <div class="section">
        <h2>5. Cost by AWS Service</h2>
        {build_comparison_table(
            service_comparison,
            "service",
            "AWS Service",
            CONFIG["top_results"],
        )}
    </div>

    <div class="section">
        <h2>6. Cost by AWS Region</h2>
        {build_comparison_table(
            region_comparison,
            "region",
            "AWS Region",
            CONFIG["top_results"],
        )}
    </div>

    <div class="section">
        <h2>7. Cost by Usage Type</h2>
        {build_comparison_table(
            usage_type_comparison,
            "usage_type",
            "Usage Type",
            CONFIG["top_results"],
        )}
    </div>

    <div class="section">
        <h2>8. Period Details</h2>

        <table>
            <tbody>
                <tr>
                    <th>Daily Period</th>
                    <td>
                        {ranges.daily_start.isoformat()} to
                        {ranges.daily_end.isoformat()} (end exclusive)
                    </td>
                </tr>
                <tr>
                    <th>Baseline Period</th>
                    <td>
                        {ranges.baseline_start.isoformat()} to
                        {ranges.baseline_end.isoformat()} (end exclusive)
                    </td>
                </tr>
                <tr>
                    <th>Current MTD</th>
                    <td>
                        {ranges.mtd_start.isoformat()} to
                        {ranges.mtd_end.isoformat()} (end exclusive)
                    </td>
                </tr>
                <tr>
                    <th>Previous Month Same Period</th>
                    <td>
                        {ranges.previous_month_start.isoformat()} to
                        {ranges.previous_month_same_period_end.isoformat()}
                        (end exclusive)
                    </td>
                </tr>
                <tr>
                    <th>Daily vs 7-Day Average</th>
                    <td>
                        {money(baseline_comparison.difference, CONFIG["currency"])}
                        /
                        {percentage_text(baseline_comparison.percentage)}
                    </td>
                </tr>
            </tbody>
        </table>
    </div>

    <div class="footer">
        Generated automatically by AWS Billing Automation.
        Cost observations are preliminary and must be validated against
        resource metrics, application changes and the AWS Billing Console.
    </div>

</div>
</body>
</html>
"""


# =============================================================================
# S3 AND SES
# =============================================================================

def upload_files_to_s3(
    s3_client: Any,
    files: List[Path],
    report_date: str,
) -> List[str]:
    if not CONFIG["enable_s3"]:
        return []

    if not CONFIG["s3_bucket"]:
        raise ValueError(
            "S3 upload is enabled, but S3_BUCKET is not configured."
        )

    uploaded_uris = []

    for file_path in files:
        key = (
            f"{CONFIG['s3_prefix'].strip('/')}/"
            f"{report_date}/"
            f"{file_path.name}"
        )

        content_type, _ = mimetypes.guess_type(str(file_path))

        extra_args = {}

        if content_type:
            extra_args["ContentType"] = content_type

        LOGGER.info(
            "Uploading %s to s3://%s/%s",
            file_path,
            CONFIG["s3_bucket"],
            key,
        )

        s3_client.upload_file(
            str(file_path),
            CONFIG["s3_bucket"],
            key,
            ExtraArgs=extra_args if extra_args else None,
        )

        uploaded_uris.append(
            f"s3://{CONFIG['s3_bucket']}/{key}"
        )

    return uploaded_uris


def send_email_with_attachments(
    ses_client: Any,
    subject: str,
    html_body: str,
    attachments: List[Path],
) -> str:
    if not CONFIG["enable_email"]:
        LOGGER.info("SES email is disabled.")
        return "Email disabled"

    if not CONFIG["sender_email"]:
        raise ValueError(
            "Email is enabled, but SENDER_EMAIL is not configured."
        )

    if not CONFIG["recipient_emails"]:
        raise ValueError(
            "Email is enabled, but RECIPIENT_EMAILS is not configured."
        )

    message = MIMEMultipart()
    message["Subject"] = subject
    message["From"] = CONFIG["sender_email"]
    message["To"] = ", ".join(CONFIG["recipient_emails"])

    message.attach(
        MIMEText(
            html_body,
            "html",
            "utf-8",
        )
    )

    for attachment_path in attachments:
        with attachment_path.open("rb") as attachment_file:
            part = MIMEApplication(
                attachment_file.read(),
                Name=attachment_path.name,
            )

        part["Content-Disposition"] = (
            f'attachment; filename="{attachment_path.name}"'
        )
        message.attach(part)

    response = ses_client.send_raw_email(
        Source=CONFIG["sender_email"],
        Destinations=CONFIG["recipient_emails"],
        RawMessage={
            "Data": message.as_string(),
        },
    )

    return response.get("MessageId", "Unknown")


# =============================================================================
# MAIN REPORT WORKFLOW
# =============================================================================

def run_billing_report(
    report_type: str,
    profile_name: Optional[str] = None,
    output_file: Optional[str] = None,
    no_email: bool = False,
    no_s3: bool = False,
    as_of: Optional[date] = None,
) -> Dict[str, Any]:
    if no_email:
        CONFIG["enable_email"] = False

    if no_s3:
        CONFIG["enable_s3"] = False

    timezone_name = CONFIG["report_timezone"]
    report_timezone = ZoneInfo(timezone_name)
    generated_at = datetime.now(report_timezone)

    ranges = calculate_date_ranges(
        timezone_name=timezone_name,
        as_of=as_of,
    )

    session = create_session(profile_name=profile_name)
    clients = create_clients(session)

    LOGGER.info("Validating AWS identity...")
    identity = get_caller_identity(clients["sts"])

    LOGGER.info(
        "Running billing report from AWS account %s",
        identity["Account"],
    )

    LOGGER.info("Collecting AWS Organizations account mapping...")
    account_mapping = get_organization_accounts(
        clients["organizations"]
    )

    LOGGER.info("Collecting yesterday's total cost...")
    daily_cost = get_total_cost(
        clients["ce"],
        ranges.daily_start,
        ranges.daily_end,
    )

    LOGGER.info("Collecting previous-day total cost...")
    previous_day_cost = get_total_cost(
        clients["ce"],
        ranges.previous_day,
        ranges.yesterday,
    )

    LOGGER.info("Collecting seven-day baseline...")
    baseline_trend = get_daily_cost_trend(
        clients["ce"],
        ranges.baseline_start,
        ranges.baseline_end,
    )

    baseline_values = [
        row["cost"]
        for row in baseline_trend
    ]

    baseline_average = (
        mean(baseline_values)
        if baseline_values
        else 0.0
    )

    LOGGER.info("Collecting month-to-date cost...")
    mtd_cost = get_total_cost(
        clients["ce"],
        ranges.mtd_start,
        ranges.mtd_end,
    )

    LOGGER.info("Collecting previous-month same-period cost...")
    previous_same_period_cost = get_total_cost(
        clients["ce"],
        ranges.previous_month_start,
        ranges.previous_month_same_period_end,
    )

    LOGGER.info("Collecting previous full-month cost...")
    previous_full_month_cost = get_total_cost(
        clients["ce"],
        ranges.previous_full_month_start,
        ranges.previous_full_month_end,
        granularity="MONTHLY",
    )

    # Daily trend includes baseline plus yesterday.
    LOGGER.info("Collecting daily cost trend...")
    daily_trend = get_daily_cost_trend(
        clients["ce"],
        ranges.baseline_start,
        ranges.daily_end,
    )

    LOGGER.info("Collecting account-level comparison...")
    account_comparison = get_grouped_period_comparison(
        clients["ce"],
        ranges.daily_start,
        ranges.daily_end,
        ranges.previous_day,
        ranges.yesterday,
        "LINKED_ACCOUNT",
    )
    apply_account_names(
        account_comparison,
        account_mapping,
    )

    LOGGER.info("Collecting service-level comparison...")
    service_comparison = get_grouped_period_comparison(
        clients["ce"],
        ranges.daily_start,
        ranges.daily_end,
        ranges.previous_day,
        ranges.yesterday,
        "SERVICE",
    )

    LOGGER.info("Collecting region-level comparison...")
    region_comparison = get_grouped_period_comparison(
        clients["ce"],
        ranges.daily_start,
        ranges.daily_end,
        ranges.previous_day,
        ranges.yesterday,
        "REGION",
    )

    LOGGER.info("Collecting usage-type comparison...")
    usage_type_comparison = get_grouped_period_comparison(
        clients["ce"],
        ranges.daily_start,
        ranges.daily_end,
        ranges.previous_day,
        ranges.yesterday,
        "USAGE_TYPE",
    )

    daily_comparison = compare_costs(
        daily_cost,
        previous_day_cost,
    )

    baseline_comparison = compare_costs(
        daily_cost,
        baseline_average,
    )

    monthly_comparison = compare_costs(
        mtd_cost,
        previous_same_period_cost,
    )

    month_end_projection = calculate_month_end_projection(
        mtd_cost,
        ranges,
    )

    budget_metrics = get_budget_metrics(
        mtd_cost,
        month_end_projection,
    )

    overall_status = determine_overall_status(
        daily_comparison,
        month_end_projection,
    )

    rca_findings = build_rca_findings(
        daily_comparison,
        service_comparison,
        account_comparison,
        region_comparison,
        usage_type_comparison,
    )

    html_report = generate_html_report(
        identity=identity,
        ranges=ranges,
        generated_at=generated_at,
        report_type=report_type,
        daily_cost=daily_cost,
        previous_day_cost=previous_day_cost,
        baseline_average=baseline_average,
        mtd_cost=mtd_cost,
        previous_same_period_cost=previous_same_period_cost,
        previous_full_month_cost=previous_full_month_cost,
        month_end_projection=month_end_projection,
        budget_metrics=budget_metrics,
        daily_comparison=daily_comparison,
        baseline_comparison=baseline_comparison,
        monthly_comparison=monthly_comparison,
        overall_status=overall_status,
        daily_trend=daily_trend,
        account_comparison=account_comparison,
        service_comparison=service_comparison,
        region_comparison=region_comparison,
        usage_type_comparison=usage_type_comparison,
        rca_findings=rca_findings,
    )

    report_date = ranges.today.isoformat()

    output_dir = Path(
        os.getenv(
            "OUTPUT_DIRECTORY",
            "/tmp/aws-billing-reports"
            if os.getenv("AWS_LAMBDA_FUNCTION_NAME")
            else ".",
        )
    ).resolve()

    ensure_output_directory(output_dir)

    if output_file:
        html_file = Path(output_file).expanduser().resolve()
        ensure_output_directory(html_file.parent)
    else:
        html_file = (
            output_dir
            / f"aws_{report_type}_billing_report_{report_date}.html"
        )

    html_file.write_text(
        html_report,
        encoding="utf-8",
    )

    LOGGER.info("HTML report created: %s", html_file)

    csv_files = create_csv_reports(
        output_dir=output_dir,
        report_date=report_date,
        daily_trend=daily_trend,
        account_comparison=account_comparison,
        service_comparison=service_comparison,
        region_comparison=region_comparison,
        usage_type_comparison=usage_type_comparison,
    )

    all_files = [html_file] + csv_files

    uploaded_uris = upload_files_to_s3(
        clients["s3"],
        all_files,
        report_date,
    )

    subject = (
        f"[{overall_status}] AWS {report_type.title()} Billing Report | "
        f"{report_date} | "
        f"Daily Cost {money(daily_cost, CONFIG['currency'])}"
    )

    email_message_id = send_email_with_attachments(
        clients["ses"],
        subject,
        html_report,
        csv_files,
    )

    result = {
        "status": "success",
        "overall_status": overall_status,
        "report_type": report_type,
        "billing_account": identity["Account"],
        "report_date": report_date,
        "latest_billing_date": ranges.yesterday.isoformat(),
        "daily_cost": round(daily_cost, 6),
        "previous_day_cost": round(previous_day_cost, 6),
        "daily_difference": round(daily_comparison.difference, 6),
        "daily_percentage_change": daily_comparison.percentage,
        "baseline_average": round(baseline_average, 6),
        "mtd_cost": round(mtd_cost, 6),
        "previous_same_period_cost": round(
            previous_same_period_cost,
            6,
        ),
        "projected_month_end_cost": round(
            month_end_projection,
            6,
        ),
        "html_report": str(html_file),
        "csv_reports": [str(path) for path in csv_files],
        "s3_files": uploaded_uris,
        "ses_message_id": email_message_id,
    }

    LOGGER.info(
        "Billing report completed successfully:\n%s",
        json.dumps(result, indent=2, default=str),
    )

    return result


# =============================================================================
# COMMAND-LINE INTERFACE
# =============================================================================

def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="AWS daily and monthly billing automation."
    )

    parser.add_argument(
        "--report-type",
        choices=["daily", "monthly"],
        default="daily",
        help="Report execution mode.",
    )

    parser.add_argument(
        "--profile",
        help="Optional AWS CLI profile name.",
    )

    parser.add_argument(
        "--output",
        help="Optional HTML output file path.",
    )

    parser.add_argument(
        "--no-email",
        action="store_true",
        help="Generate the report without sending SES email.",
    )

    parser.add_argument(
        "--no-s3",
        action="store_true",
        help="Generate the report without uploading to S3.",
    )

    parser.add_argument(
        "--as-of-date",
        help=(
            "Optional report date in YYYY-MM-DD format. "
            "Useful for testing historical periods."
        ),
    )

    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable detailed debug logging.",
    )

    return parser.parse_args()


def main() -> int:
    args = parse_arguments()
    configure_logging(args.verbose)

    as_of = None

    if args.as_of_date:
        try:
            as_of = date.fromisoformat(args.as_of_date)
        except ValueError:
            LOGGER.error(
                "Invalid --as-of-date. Use YYYY-MM-DD."
            )
            return 2

    try:
        result = run_billing_report(
            report_type=args.report_type,
            profile_name=args.profile,
            output_file=args.output,
            no_email=args.no_email,
            no_s3=args.no_s3,
            as_of=as_of,
        )

        print(json.dumps(result, indent=2, default=str))
        return 0

    except ProfileNotFound as exc:
        LOGGER.error("AWS profile was not found: %s", exc)
        return 3

    except (ClientError, BotoCoreError) as exc:
        LOGGER.error("AWS API error: %s", exc)

        if LOGGER.isEnabledFor(logging.DEBUG):
            LOGGER.debug(traceback.format_exc())

        return 4

    except Exception as exc:
        LOGGER.error("Automation failed: %s", exc)

        if LOGGER.isEnabledFor(logging.DEBUG):
            LOGGER.debug(traceback.format_exc())

        return 5


# =============================================================================
# AWS LAMBDA HANDLER
# =============================================================================

def lambda_handler(
    event: Optional[Dict[str, Any]],
    context: Any,
) -> Dict[str, Any]:
    """
    Example EventBridge input:

    {
        "report_type": "daily",
        "no_email": false,
        "no_s3": false
    }
    """
    configure_logging(
        os.getenv("LOG_LEVEL", "INFO").upper() == "DEBUG"
    )

    event = event or {}

    try:
        as_of = None

        if event.get("as_of_date"):
            as_of = date.fromisoformat(event["as_of_date"])

        result = run_billing_report(
            report_type=event.get("report_type", "daily"),
            profile_name=None,
            output_file=None,
            no_email=bool(event.get("no_email", False)),
            no_s3=bool(event.get("no_s3", False)),
            as_of=as_of,
        )

        return {
            "statusCode": 200,
            "body": json.dumps(result, default=str),
        }

    except Exception as exc:
        LOGGER.exception("Lambda billing automation failed.")

        return {
            "statusCode": 500,
            "body": json.dumps(
                {
                    "status": "failed",
                    "error": str(exc),
                }
            ),
        }


if __name__ == "__main__":
    sys.exit(main())