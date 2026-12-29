#!/usr/bin/env python3

import argparse
import csv
import json
import sys

from datetime import date, datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path

import boto3
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    NoCredentialsError,
    ProfileNotFound,
)


COST_EXPLORER_REGION = "us-east-1"
DEFAULT_METRIC = "UnblendedCost"


def parse_decimal(value):
    """Validate and convert a command-line value into Decimal."""
    try:
        decimal_value = Decimal(str(value))

        if decimal_value <= 0:
            raise argparse.ArgumentTypeError(
                "Threshold must be greater than zero."
            )

        return decimal_value

    except InvalidOperation as error:
        raise argparse.ArgumentTypeError(
            f"Invalid numeric value: {value}"
        ) from error


def parse_arguments():
    parser = argparse.ArgumentParser(
        description=(
            "Investigate AWS daily cost increases and compare the "
            "projected monthly cost against configured thresholds."
        ),
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )

    parser.add_argument(
        "--daily-threshold",
        required=True,
        type=parse_decimal,
        help="Daily AWS cost threshold in USD, for example 900.",
    )

    parser.add_argument(
        "--monthly-threshold",
        required=True,
        type=parse_decimal,
        help="Monthly projected cost threshold in USD, for example 25000.",
    )

    parser.add_argument(
        "--profile",
        required=False,
        help=(
            "Optional AWS CLI profile. If omitted, the default AWS "
            "credential chain is used."
        ),
    )

    parser.add_argument(
        "--metric",
        default=DEFAULT_METRIC,
        choices=[
            "UnblendedCost",
            "BlendedCost",
            "AmortizedCost",
            "NetUnblendedCost",
            "NetAmortizedCost",
        ],
        help="AWS Cost Explorer cost metric.",
    )

    parser.add_argument(
        "--top",
        type=int,
        default=15,
        help="Number of top service cost increases to display.",
    )

    parser.add_argument(
        "--lookback-days",
        type=int,
        default=4,
        help="Number of completed days to include in the daily trend.",
    )

    parser.add_argument(
        "--output",
        default="aws_cost_investigation_report.json",
        help="JSON output report file.",
    )

    parser.add_argument(
        "--csv-output",
        default="aws_service_cost_increase.csv",
        help="CSV output file for service-level cost increases.",
    )

    return parser.parse_args()


def create_session(profile=None):
    """
    Create a Boto3 session.

    If profile is provided, use it.
    Otherwise, use environment variables, instance role, task role,
    web identity, or the default configured profile.
    """
    if profile:
        return boto3.Session(profile_name=profile)

    return boto3.Session()


def detect_region(session):
    """
    Detect the configured AWS region.

    Cost Explorer is called through us-east-1 because it is a global
    billing service. The detected region is retained in the report.
    """
    return session.region_name or "not-configured"


def get_account_id(session):
    sts = session.client("sts")
    response = sts.get_caller_identity()
    return response["Account"]


def get_total_cost(ce_client, start_date, end_date, metric):
    response = ce_client.get_cost_and_usage(
        TimePeriod={
            "Start": start_date,
            "End": end_date,
        },
        Granularity="DAILY",
        Metrics=[metric],
    )

    total = Decimal("0")

    for period in response.get("ResultsByTime", []):
        amount = period.get("Total", {}).get(metric, {}).get(
            "Amount",
            "0",
        )
        total += Decimal(amount)

    return total


def get_month_to_date_cost(
    ce_client,
    month_start,
    end_date,
    metric,
):
    response = ce_client.get_cost_and_usage(
        TimePeriod={
            "Start": month_start,
            "End": end_date,
        },
        Granularity="MONTHLY",
        Metrics=[metric],
    )

    results = response.get("ResultsByTime", [])

    if not results:
        return Decimal("0")

    amount = results[0].get("Total", {}).get(metric, {}).get(
        "Amount",
        "0",
    )

    return Decimal(amount)


def get_daily_cost_trend(
    ce_client,
    start_date,
    end_date,
    metric,
):
    response = ce_client.get_cost_and_usage(
        TimePeriod={
            "Start": start_date,
            "End": end_date,
        },
        Granularity="DAILY",
        Metrics=[metric],
    )

    daily_trend = []

    for period in response.get("ResultsByTime", []):
        amount = period.get("Total", {}).get(metric, {}).get(
            "Amount",
            "0",
        )

        daily_trend.append(
            {
                "date": period["TimePeriod"]["Start"],
                "cost": Decimal(amount),
                "estimated": period.get("Estimated", False),
            }
        )

    return daily_trend


def get_service_costs(
    ce_client,
    start_date,
    end_date,
    metric,
):
    service_costs = {}
    next_page_token = None

    while True:
        request = {
            "TimePeriod": {
                "Start": start_date,
                "End": end_date,
            },
            "Granularity": "DAILY",
            "Metrics": [metric],
            "GroupBy": [
                {
                    "Type": "DIMENSION",
                    "Key": "SERVICE",
                }
            ],
        }

        if next_page_token:
            request["NextPageToken"] = next_page_token

        response = ce_client.get_cost_and_usage(**request)

        for period in response.get("ResultsByTime", []):
            for group in period.get("Groups", []):
                service_name = group["Keys"][0]
                amount = Decimal(
                    group["Metrics"][metric]["Amount"]
                )

                service_costs[service_name] = (
                    service_costs.get(
                        service_name,
                        Decimal("0"),
                    )
                    + amount
                )

        next_page_token = response.get("NextPageToken")

        if not next_page_token:
            break

    return service_costs


def compare_service_costs(
    previous_service_costs,
    current_service_costs,
):
    all_services = set(previous_service_costs) | set(
        current_service_costs
    )

    comparison = []

    for service_name in all_services:
        previous_cost = previous_service_costs.get(
            service_name,
            Decimal("0"),
        )

        current_cost = current_service_costs.get(
            service_name,
            Decimal("0"),
        )

        increase = current_cost - previous_cost

        if previous_cost > 0:
            percentage_change = (
                increase / previous_cost
            ) * Decimal("100")
        elif current_cost > 0:
            percentage_change = None
        else:
            percentage_change = Decimal("0")

        comparison.append(
            {
                "service": service_name,
                "previous_cost": previous_cost,
                "current_cost": current_cost,
                "increase": increase,
                "percentage_change": percentage_change,
            }
        )

    return sorted(
        comparison,
        key=lambda item: item["increase"],
        reverse=True,
    )


def get_remaining_month_forecast(
    ce_client,
    forecast_start,
    next_month_start,
    metric,
):
    """
    Retrieve forecast for the remaining month.

    Returns zero when there are no future days remaining in the month.
    """
    if forecast_start >= next_month_start:
        return Decimal("0")

    response = ce_client.get_cost_forecast(
        TimePeriod={
            "Start": forecast_start,
            "End": next_month_start,
        },
        Metric=metric,
        Granularity="MONTHLY",
        PredictionIntervalLevel=80,
    )

    return Decimal(response["Total"]["Amount"])


def calculate_simple_projection(
    month_to_date_cost,
    completed_days,
    days_in_month,
):
    if completed_days <= 0:
        return Decimal("0")

    average_daily_cost = (
        month_to_date_cost / Decimal(completed_days)
    )

    projected_monthly_cost = (
        average_daily_cost * Decimal(days_in_month)
    )

    return projected_monthly_cost


def money(value):
    return f"${value:,.2f}"


def decimal_to_float(value):
    if value is None:
        return None

    return float(value)


def write_json_report(report, output_file):
    output_path = Path(output_file)

    with output_path.open(
        "w",
        encoding="utf-8",
    ) as file_handle:
        json.dump(
            report,
            file_handle,
            indent=2,
            ensure_ascii=False,
        )

    return output_path.resolve()


def write_service_csv(service_results, output_file):
    output_path = Path(output_file)

    with output_path.open(
        "w",
        newline="",
        encoding="utf-8",
    ) as file_handle:
        fieldnames = [
            "service",
            "previous_cost",
            "current_cost",
            "increase",
            "percentage_change",
        ]

        writer = csv.DictWriter(
            file_handle,
            fieldnames=fieldnames,
        )

        writer.writeheader()

        for item in service_results:
            writer.writerow(
                {
                    "service": item["service"],
                    "previous_cost": (
                        f"{item['previous_cost']:.6f}"
                    ),
                    "current_cost": (
                        f"{item['current_cost']:.6f}"
                    ),
                    "increase": f"{item['increase']:.6f}",
                    "percentage_change": (
                        ""
                        if item["percentage_change"] is None
                        else f"{item['percentage_change']:.2f}"
                    ),
                }
            )

    return output_path.resolve()


def print_report(
    account_id,
    profile,
    detected_region,
    analysed_date,
    preceding_date,
    previous_cost,
    current_cost,
    daily_increase,
    daily_percentage,
    month_to_date,
    remaining_forecast,
    projected_month_total,
    simple_projection,
    daily_threshold,
    monthly_threshold,
    top_service_increases,
    daily_trend,
):
    daily_threshold_breached = current_cost > daily_threshold
    monthly_threshold_breached = (
        projected_month_total > monthly_threshold
    )

    print()
    print("=" * 80)
    print("AWS COST INVESTIGATION REPORT")
    print("=" * 80)

    print(f"AWS account             : {account_id}")
    print(f"AWS profile             : {profile or 'default credential chain'}")
    print(f"Detected region         : {detected_region}")
    print(f"Cost Explorer endpoint  : {COST_EXPLORER_REGION}")
    print(f"Analysed date           : {analysed_date}")
    print(f"Comparison date         : {preceding_date}")

    print()
    print("DAILY COST ANALYSIS")
    print("-" * 80)
    print(f"Previous daily cost     : {money(previous_cost)}")
    print(f"Current daily cost      : {money(current_cost)}")
    print(f"Daily increase          : {money(daily_increase)}")

    if daily_percentage is None:
        print("Percentage increase     : New cost / no previous baseline")
    else:
        print(f"Percentage increase     : {daily_percentage:,.2f}%")

    print(f"Daily threshold         : {money(daily_threshold)}")
    print(
        "Daily threshold status  : "
        + (
            "BREACHED"
            if daily_threshold_breached
            else "WITHIN THRESHOLD"
        )
    )

    print()
    print("MONTHLY COST ANALYSIS")
    print("-" * 80)
    print(f"Month-to-date cost      : {money(month_to_date)}")
    print(f"Remaining forecast      : {money(remaining_forecast)}")
    print(f"Projected month total   : {money(projected_month_total)}")
    print(f"Run-rate projection     : {money(simple_projection)}")
    print(f"Monthly threshold       : {money(monthly_threshold)}")
    print(
        "Monthly threshold status: "
        + (
            "FORECAST BREACH"
            if monthly_threshold_breached
            else "WITHIN THRESHOLD"
        )
    )

    print()
    print("DAILY TREND")
    print("-" * 80)

    previous_trend_cost = None

    for item in daily_trend:
        trend_cost = item["cost"]

        if previous_trend_cost is None:
            change_text = "baseline"
        else:
            trend_change = trend_cost - previous_trend_cost
            change_text = f"change {money(trend_change)}"

        estimated_text = (
            " estimated"
            if item["estimated"]
            else ""
        )

        print(
            f"{item['date']}: "
            f"{money(trend_cost)} "
            f"({change_text}){estimated_text}"
        )

        previous_trend_cost = trend_cost

    print()
    print("TOP SERVICE COST INCREASES")
    print("-" * 80)

    positive_increases = [
        item
        for item in top_service_increases
        if item["increase"] > 0
    ]

    if not positive_increases:
        print("No positive service-level cost increases identified.")
    else:
        for index, item in enumerate(
            positive_increases,
            start=1,
        ):
            if item["percentage_change"] is None:
                percentage_text = "new spend"
            else:
                percentage_text = (
                    f"{item['percentage_change']:,.2f}%"
                )

            print(
                f"{index:>2}. {item['service']}\n"
                f"    Previous : {money(item['previous_cost'])}\n"
                f"    Current  : {money(item['current_cost'])}\n"
                f"    Increase : {money(item['increase'])} "
                f"({percentage_text})"
            )

    print()
    print("OVERALL STATUS")
    print("-" * 80)

    if daily_threshold_breached or monthly_threshold_breached:
        print("ATTENTION REQUIRED")

        if daily_threshold_breached:
            excess = current_cost - daily_threshold
            print(
                f"- Daily spend exceeded the threshold by "
                f"{money(excess)}."
            )

        if monthly_threshold_breached:
            excess = projected_month_total - monthly_threshold
            print(
                f"- Projected monthly cost exceeded the threshold "
                f"by {money(excess)}."
            )
    else:
        print("No configured threshold was breached.")

    print("=" * 80)


def main():
    args = parse_arguments()

    if args.top <= 0:
        print(
            "ERROR: --top must be greater than zero.",
            file=sys.stderr,
        )
        return 2

    if args.lookback_days < 2:
        print(
            "ERROR: --lookback-days must be at least 2.",
            file=sys.stderr,
        )
        return 2

    try:
        session = create_session(args.profile)
        detected_region = detect_region(session)

        ce_client = session.client(
            "ce",
            region_name=COST_EXPLORER_REGION,
        )

        account_id = get_account_id(session)

        today = date.today()
        yesterday = today - timedelta(days=1)
        preceding_day = today - timedelta(days=2)
        month_start = today.replace(day=1)

        if today.month == 12:
            next_month_start = date(
                today.year + 1,
                1,
                1,
            )
        else:
            next_month_start = date(
                today.year,
                today.month + 1,
                1,
            )

        days_in_month = (
            next_month_start - month_start
        ).days

        completed_days = (
            today - month_start
        ).days

        previous_cost = get_total_cost(
            ce_client=ce_client,
            start_date=preceding_day.isoformat(),
            end_date=yesterday.isoformat(),
            metric=args.metric,
        )

        current_cost = get_total_cost(
            ce_client=ce_client,
            start_date=yesterday.isoformat(),
            end_date=today.isoformat(),
            metric=args.metric,
        )

        daily_increase = current_cost - previous_cost

        if previous_cost > 0:
            daily_percentage = (
                daily_increase / previous_cost
            ) * Decimal("100")
        elif current_cost > 0:
            daily_percentage = None
        else:
            daily_percentage = Decimal("0")

        month_to_date = get_month_to_date_cost(
            ce_client=ce_client,
            month_start=month_start.isoformat(),
            end_date=today.isoformat(),
            metric=args.metric,
        )

        try:
            remaining_forecast = get_remaining_month_forecast(
                ce_client=ce_client,
                forecast_start=today.isoformat(),
                next_month_start=next_month_start.isoformat(),
                metric=args.metric,
            )
        except ClientError as forecast_error:
            print(
                "WARNING: AWS forecast could not be retrieved. "
                f"{forecast_error}",
                file=sys.stderr,
            )
            remaining_forecast = Decimal("0")

        projected_month_total = (
            month_to_date + remaining_forecast
        )

        simple_projection = calculate_simple_projection(
            month_to_date_cost=month_to_date,
            completed_days=completed_days,
            days_in_month=days_in_month,
        )

        previous_service_costs = get_service_costs(
            ce_client=ce_client,
            start_date=preceding_day.isoformat(),
            end_date=yesterday.isoformat(),
            metric=args.metric,
        )

        current_service_costs = get_service_costs(
            ce_client=ce_client,
            start_date=yesterday.isoformat(),
            end_date=today.isoformat(),
            metric=args.metric,
        )

        all_service_comparisons = compare_service_costs(
            previous_service_costs=previous_service_costs,
            current_service_costs=current_service_costs,
        )

        top_service_increases = all_service_comparisons[
            : args.top
        ]

        trend_start = today - timedelta(
            days=args.lookback_days
        )

        daily_trend = get_daily_cost_trend(
            ce_client=ce_client,
            start_date=trend_start.isoformat(),
            end_date=today.isoformat(),
            metric=args.metric,
        )

        daily_threshold_breached = (
            current_cost > args.daily_threshold
        )

        monthly_threshold_breached = (
            projected_month_total > args.monthly_threshold
        )

        print_report(
            account_id=account_id,
            profile=args.profile,
            detected_region=detected_region,
            analysed_date=yesterday.isoformat(),
            preceding_date=preceding_day.isoformat(),
            previous_cost=previous_cost,
            current_cost=current_cost,
            daily_increase=daily_increase,
            daily_percentage=daily_percentage,
            month_to_date=month_to_date,
            remaining_forecast=remaining_forecast,
            projected_month_total=projected_month_total,
            simple_projection=simple_projection,
            daily_threshold=args.daily_threshold,
            monthly_threshold=args.monthly_threshold,
            top_service_increases=top_service_increases,
            daily_trend=daily_trend,
        )

        json_report = {
            "generated_at_utc": datetime.now(
                timezone.utc
            ).isoformat(),
            "account_id": account_id,
            "profile": args.profile,
            "credential_source": (
                f"profile:{args.profile}"
                if args.profile
                else "default credential chain"
            ),
            "detected_region": detected_region,
            "cost_explorer_region": COST_EXPLORER_REGION,
            "metric": args.metric,
            "analysed_date": yesterday.isoformat(),
            "comparison_date": preceding_day.isoformat(),
            "thresholds": {
                "daily": decimal_to_float(
                    args.daily_threshold
                ),
                "monthly": decimal_to_float(
                    args.monthly_threshold
                ),
            },
            "daily_analysis": {
                "previous_cost": decimal_to_float(
                    previous_cost
                ),
                "current_cost": decimal_to_float(
                    current_cost
                ),
                "increase": decimal_to_float(
                    daily_increase
                ),
                "percentage_change": decimal_to_float(
                    daily_percentage
                ),
                "threshold_breached": (
                    daily_threshold_breached
                ),
            },
            "monthly_analysis": {
                "month_to_date_cost": decimal_to_float(
                    month_to_date
                ),
                "remaining_forecast": decimal_to_float(
                    remaining_forecast
                ),
                "projected_month_total": decimal_to_float(
                    projected_month_total
                ),
                "simple_run_rate_projection": decimal_to_float(
                    simple_projection
                ),
                "threshold_breached": (
                    monthly_threshold_breached
                ),
            },
            "daily_trend": [
                {
                    "date": item["date"],
                    "cost": decimal_to_float(item["cost"]),
                    "estimated": item["estimated"],
                }
                for item in daily_trend
            ],
            "top_service_increases": [
                {
                    "service": item["service"],
                    "previous_cost": decimal_to_float(
                        item["previous_cost"]
                    ),
                    "current_cost": decimal_to_float(
                        item["current_cost"]
                    ),
                    "increase": decimal_to_float(
                        item["increase"]
                    ),
                    "percentage_change": decimal_to_float(
                        item["percentage_change"]
                    ),
                }
                for item in top_service_increases
            ],
            "alert": (
                daily_threshold_breached
                or monthly_threshold_breached
            ),
        }

        json_output_path = write_json_report(
            report=json_report,
            output_file=args.output,
        )

        csv_output_path = write_service_csv(
            service_results=all_service_comparisons,
            output_file=args.csv_output,
        )

        print()
        print(f"JSON report: {json_output_path}")
        print(f"CSV report : {csv_output_path}")

        if (
            daily_threshold_breached
            or monthly_threshold_breached
        ):
            return 1

        return 0

    except ProfileNotFound as error:
        print(
            f"ERROR: AWS profile was not found: {error}",
            file=sys.stderr,
        )
        return 2

    except NoCredentialsError:
        print(
            "ERROR: AWS credentials were not found. Configure an "
            "AWS profile, environment variables, or an IAM role.",
            file=sys.stderr,
        )
        return 2

    except ClientError as error:
        error_details = error.response.get(
            "Error",
            {},
        )

        error_code = error_details.get(
            "Code",
            "Unknown",
        )

        error_message = error_details.get(
            "Message",
            str(error),
        )

        print(
            f"ERROR: AWS API returned {error_code}: "
            f"{error_message}",
            file=sys.stderr,
        )
        return 2

    except BotoCoreError as error:
        print(
            f"ERROR: AWS SDK error: {error}",
            file=sys.stderr,
        )
        return 2

    except Exception as error:
        print(
            f"ERROR: Unexpected failure: {error}",
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    sys.exit(main())