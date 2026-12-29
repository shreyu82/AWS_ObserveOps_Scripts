from datetime import datetime, timedelta, timezone
import argparse
import sys
import textwrap
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import boto3
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    NoCredentialsError,
    ProfileNotFound,
)


# ============================================================
# CONFIGURATION FOR VS CODE
# ============================================================

# Keep None to use default AWS CLI credentials.
# Example: AWS_PROFILE = "rheem-prod"
AWS_PROFILE = None

AWS_REGIONS = ["us-east-1", "us-east-2"]

# Time-filter mode:
#   "LAST_HOURS"  -> scan instances launched within the last RECENT_HOURS.
#   "DATE_RANGE"  -> scan instances launched from FROM_DATETIME through TO_DATETIME.
TIME_FILTER_MODE = "LAST_HOURS"

# Used only when TIME_FILTER_MODE = "LAST_HOURS".
# Examples: 24 = last day, 168 = last seven days, 720 = approximately 30 days.
RECENT_HOURS = 24

# Used only when TIME_FILTER_MODE = "DATE_RANGE".
# Input format: YYYY-MM-DD HH:MM:SS
# The range is inclusive: FROM_DATETIME <= LaunchTime <= TO_DATETIME.
FROM_DATETIME = "2026-08-25 00:00:00"
TO_DATETIME = "2026-08-26 23:59:59"

# Timezone used to interpret FROM_DATETIME and TO_DATETIME.
# For India, keep Asia/Kolkata. For UTC, use UTC.
INPUT_TIMEZONE = "Asia/Kolkata"
DATETIME_FORMAT = "%Y-%m-%d %H:%M:%S"

INCLUDE_STOPPED_INSTANCES = True
VERIFY_EKS_WITH_API = True

# Table display configuration.
TABLE_MAX_WIDTH = 28
SHOW_NETWORK_TABLE = True


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def get_tag_value(tags, possible_keys):
    """Return the first non-empty matching EC2 tag value."""
    tag_dictionary = {
        str(tag.get("Key", "")).lower(): str(tag.get("Value", ""))
        for tag in (tags or [])
    }
    for key in possible_keys:
        value = tag_dictionary.get(key.lower())
        if value:
            return value
    return ""


def tags_to_dictionary(tags):
    """Convert an AWS tag list into a dictionary."""
    return {
        str(tag.get("Key", "")): str(tag.get("Value", ""))
        for tag in (tags or [])
        if tag.get("Key")
    }


def format_datetime(value):
    """Format an AWS datetime in UTC."""
    if not value:
        return "N/A"
    return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def calculate_age(launch_time, current_time, instance_state):
    """Calculate elapsed time since the current EC2 launch."""
    if not launch_time:
        return "N/A"

    total_seconds = max(int((current_time - launch_time).total_seconds()), 0)
    days, remaining = divmod(total_seconds, 86400)
    hours, remaining = divmod(remaining, 3600)
    minutes, _ = divmod(remaining, 60)

    if days:
        result = f"{days}d {hours}h {minutes}m"
    elif hours:
        result = f"{hours}h {minutes}m"
    else:
        result = f"{minutes}m"

    if instance_state != "running":
        result += f" ({instance_state})"
    return result


def truncate(value, width=TABLE_MAX_WIDTH):
    """Shorten long values for readable console tables."""
    text = "N/A" if value is None or value == "" else str(value)
    if len(text) <= width:
        return text
    return text[: max(width - 3, 1)] + "..."


def print_table(headers, rows, max_width=TABLE_MAX_WIDTH):
    """Print an ASCII table without requiring third-party packages."""
    if not rows:
        print("No records found.")
        return

    normalized_rows = []
    for row in rows:
        normalized_rows.append([truncate(value, max_width) for value in row])

    widths = []
    for index, header in enumerate(headers):
        values = [str(row[index]) for row in normalized_rows]
        widths.append(min(max([len(str(header))] + [len(v) for v in values]), max_width))

    separator = "+-" + "-+-".join("-" * width for width in widths) + "-+"
    header_line = "| " + " | ".join(
        str(header).ljust(widths[index]) for index, header in enumerate(headers)
    ) + " |"

    print(separator)
    print(header_line)
    print(separator)
    for row in normalized_rows:
        print("| " + " | ".join(
            str(value).ljust(widths[index]) for index, value in enumerate(row)
        ) + " |")
    print(separator)


# ============================================================
# INSTANCE USAGE DETECTION
# ============================================================

def detect_eks(tags):
    """Detect EKS cluster and node group from EC2 tags."""
    tag_dictionary = tags_to_dictionary(tags)
    cluster_name = ""
    nodegroup_name = ""

    for key, value in tag_dictionary.items():
        lower_key = key.lower()
        if lower_key.startswith("kubernetes.io/cluster/"):
            cluster_name = key.split("/", 2)[-1]
        elif lower_key in ["eks:cluster-name", "alpha.eksctl.io/cluster-name"]:
            cluster_name = value
        elif lower_key in ["eks:nodegroup-name", "alpha.eksctl.io/nodegroup-name"]:
            nodegroup_name = value

    return bool(cluster_name or nodegroup_name), cluster_name, nodegroup_name


def detect_ecs(tags):
    """Detect ECS from EC2 tags."""
    tag_dictionary = tags_to_dictionary(tags)
    ecs_cluster = ""
    is_ecs = False

    for key, value in tag_dictionary.items():
        lower_key = key.lower()
        if lower_key in ["aws:ecs:clustername", "ecs:clustername"]:
            ecs_cluster = value
        if (
            lower_key.startswith("aws:ecs:")
            or lower_key.startswith("ecs:")
            or lower_key == "amazonecsmanaged"
        ):
            is_ecs = True

    return is_ecs, ecs_cluster


def detect_elastic_beanstalk(tags):
    """Detect Elastic Beanstalk from EC2 tags."""
    tag_dictionary = tags_to_dictionary(tags)
    environment_name = ""
    is_beanstalk = False

    for key, value in tag_dictionary.items():
        lower_key = key.lower()
        if lower_key == "elasticbeanstalk:environment-name":
            environment_name = value
        if lower_key.startswith("elasticbeanstalk:"):
            is_beanstalk = True

    return is_beanstalk, environment_name


def get_autoscaling_group(tags):
    """Return the Auto Scaling group name from EC2 tags."""
    return get_tag_value(tags, ["aws:autoscaling:groupName"])


def get_eks_nodegroups(session, region, cluster_name, cache):
    """Return EKS managed node groups; tolerate missing EKS permission."""
    cache_key = f"{region}:{cluster_name}"
    if cache_key in cache:
        return cache[cache_key]
    if not cluster_name or not VERIFY_EKS_WITH_API:
        return []

    nodegroups = []
    try:
        eks_client = session.client("eks", region_name=region)
        paginator = eks_client.get_paginator("list_nodegroups")
        for page in paginator.paginate(clusterName=cluster_name):
            nodegroups.extend(page.get("nodegroups", []))
    except ClientError:
        nodegroups = []

    cache[cache_key] = nodegroups
    return nodegroups


def identify_instance_usage(session, region, tags, eks_cache):
    """Identify likely EC2 usage and return structured fields."""
    asg_name = get_autoscaling_group(tags)
    is_eks, eks_cluster, eks_nodegroup = detect_eks(tags)

    if is_eks:
        verified = get_eks_nodegroups(session, region, eks_cluster, eks_cache)
        if not eks_nodegroup and len(verified) == 1:
            eks_nodegroup = verified[0]
        return {
            "used_by": "Amazon EKS worker node",
            "eks_cluster": eks_cluster or "N/A",
            "eks_nodegroup": eks_nodegroup or (", ".join(verified) if verified else "N/A"),
            "ecs_cluster": "N/A",
            "beanstalk_environment": "N/A",
            "autoscaling_group": asg_name or "N/A",
        }

    is_ecs, ecs_cluster = detect_ecs(tags)
    if is_ecs:
        return {
            "used_by": "Amazon ECS container instance",
            "eks_cluster": "N/A",
            "eks_nodegroup": "N/A",
            "ecs_cluster": ecs_cluster or "N/A",
            "beanstalk_environment": "N/A",
            "autoscaling_group": asg_name or "N/A",
        }

    is_beanstalk, environment = detect_elastic_beanstalk(tags)
    if is_beanstalk:
        return {
            "used_by": "AWS Elastic Beanstalk",
            "eks_cluster": "N/A",
            "eks_nodegroup": "N/A",
            "ecs_cluster": "N/A",
            "beanstalk_environment": environment or "N/A",
            "autoscaling_group": asg_name or "N/A",
        }

    application_name = get_tag_value(
        tags, ["Application", "App", "Service", "Project"]
    )
    if asg_name:
        used_by = "EC2 Auto Scaling"
    elif application_name:
        used_by = f"EC2 application: {application_name}"
    else:
        used_by = "Standalone/unidentified EC2"

    return {
        "used_by": used_by,
        "eks_cluster": "N/A",
        "eks_nodegroup": "N/A",
        "ecs_cluster": "N/A",
        "beanstalk_environment": "N/A",
        "autoscaling_group": asg_name or "N/A",
    }


def parse_input_datetime(value, field_name, input_timezone):
    """Parse a configured local date/time and convert it to UTC."""
    try:
        parsed = datetime.strptime(value, DATETIME_FORMAT)
    except ValueError as error:
        raise ValueError(
            f"{field_name} must use format YYYY-MM-DD HH:MM:SS. "
            f"Received: {value}"
        ) from error

    return parsed.replace(tzinfo=input_timezone).astimezone(timezone.utc)


def parse_arguments():
    """Parse command-line arguments for time range and AWS settings."""
    parser = argparse.ArgumentParser(
        description=(
            "Report EC2 instances launched during the last N hours or "
            "within an exact From/To date-time range."
        ),
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="""Examples:
  Last 24 hours:
    python aws_recent_ec2_hosts_table_cli.py --last-hours 24

  Exact India-time range:
    python aws_recent_ec2_hosts_table_cli.py --from "2026-08-25 00:00:00" --to "2026-08-26 23:59:59"

  Exact UTC range:
    python aws_recent_ec2_hosts_table_cli.py --from "2026-08-25 00:00:00" --to "2026-08-26 23:59:59" --timezone UTC

  Specific AWS profile and regions:
    python aws_recent_ec2_hosts_table_cli.py --last-hours 48 --profile rheem-prod --regions us-east-1 us-east-2
""",
    )

    time_group = parser.add_mutually_exclusive_group()
    time_group.add_argument(
        "--last-hours",
        type=float,
        metavar="HOURS",
        help="Check instances launched during the last N hours.",
    )
    time_group.add_argument(
        "--from",
        dest="from_datetime",
        metavar="DATETIME",
        help='Start date/time, format: "YYYY-MM-DD HH:MM:SS".',
    )

    parser.add_argument(
        "--to",
        dest="to_datetime",
        metavar="DATETIME",
        help='End date/time, format: "YYYY-MM-DD HH:MM:SS".',
    )
    parser.add_argument(
        "--timezone",
        default=INPUT_TIMEZONE,
        metavar="ZONE",
        help=f"Timezone for --from and --to. Default: {INPUT_TIMEZONE}",
    )
    parser.add_argument(
        "--profile",
        default=AWS_PROFILE,
        metavar="PROFILE",
        help="AWS CLI profile name. Default: configured/default credentials.",
    )
    parser.add_argument(
        "--regions",
        nargs="+",
        default=AWS_REGIONS,
        metavar="REGION",
        help="AWS region(s) to scan. Default: us-east-1 us-east-2",
    )

    args = parser.parse_args()

    if args.from_datetime and not args.to_datetime:
        parser.error("--to is required when --from is provided.")
    if args.to_datetime and not args.from_datetime:
        parser.error("--from is required when --to is provided.")

    return args


def get_time_range(current_time, args):
    """Return UTC start/end times based on CLI arguments or defaults."""
    try:
        input_timezone = ZoneInfo(args.timezone)
    except ZoneInfoNotFoundError as error:
        raise ValueError(
            f"Invalid timezone: {args.timezone}. "
            "Examples: Asia/Kolkata or UTC."
        ) from error

    if args.last_hours is not None:
        if args.last_hours <= 0:
            raise ValueError("--last-hours must be greater than zero.")
        end_time = current_time
        start_time = current_time - timedelta(hours=args.last_hours)
        description = f"Last {args.last_hours:g} hour(s)"
        mode = "LAST_HOURS"

    elif args.from_datetime and args.to_datetime:
        start_time = parse_input_datetime(
            args.from_datetime, "--from", input_timezone
        )
        end_time = parse_input_datetime(
            args.to_datetime, "--to", input_timezone
        )
        if start_time > end_time:
            raise ValueError("--from cannot be after --to.")
        description = (
            f"Custom date range in {args.timezone}: "
            f"{args.from_datetime} to {args.to_datetime}"
        )
        mode = "DATE_RANGE"

    else:
        configured_mode = str(TIME_FILTER_MODE).strip().upper()
        if configured_mode == "LAST_HOURS":
            if RECENT_HOURS <= 0:
                raise ValueError("RECENT_HOURS must be greater than zero.")
            end_time = current_time
            start_time = current_time - timedelta(hours=RECENT_HOURS)
            description = f"Last {RECENT_HOURS} hour(s) [script default]"
            mode = "LAST_HOURS"
        elif configured_mode == "DATE_RANGE":
            start_time = parse_input_datetime(
                FROM_DATETIME, "FROM_DATETIME", input_timezone
            )
            end_time = parse_input_datetime(
                TO_DATETIME, "TO_DATETIME", input_timezone
            )
            if start_time > end_time:
                raise ValueError("FROM_DATETIME cannot be after TO_DATETIME.")
            description = (
                f"Custom date range in {args.timezone}: "
                f"{FROM_DATETIME} to {TO_DATETIME} [script default]"
            )
            mode = "DATE_RANGE"
        else:
            raise ValueError(
                'TIME_FILTER_MODE must be "LAST_HOURS" or "DATE_RANGE".'
            )

    return start_time, end_time, description, input_timezone, mode

def format_in_timezone(value, target_timezone):
    """Format an aware datetime in a selected timezone."""
    if not value:
        return "N/A"
    return value.astimezone(target_timezone).strftime(
        f"{DATETIME_FORMAT} %Z"
    )


# ============================================================
# AWS FUNCTIONS
# ============================================================

def create_aws_session(profile_name=None):
    """Create the boto3 session using an optional CLI profile."""
    if profile_name:
        return boto3.Session(profile_name=profile_name)
    return boto3.Session()


def get_account_information(session):
    """Retrieve account ID and calling identity ARN."""
    identity = session.client("sts").get_caller_identity()
    return {
        "account_id": identity.get("Account", "Unknown"),
        "identity_arn": identity.get("Arn", "Unknown"),
    }


def get_instance_states():
    states = ["pending", "running", "stopping"]
    if INCLUDE_STOPPED_INSTANCES:
        states.append("stopped")
    return states


def get_recent_instances(
    session, region, start_time, end_time, current_time, eks_cache
):
    """Retrieve recently launched EC2 instances from one region."""
    ec2_client = session.client("ec2", region_name=region)
    paginator = ec2_client.get_paginator("describe_instances")
    recent_instances = []

    pages = paginator.paginate(Filters=[{
        "Name": "instance-state-name",
        "Values": get_instance_states(),
    }])

    for page in pages:
        for reservation in page.get("Reservations", []):
            for instance in reservation.get("Instances", []):
                launch_time = instance.get("LaunchTime")
                if not launch_time or launch_time < start_time or launch_time > end_time:
                    continue

                tags = instance.get("Tags", [])
                state = instance.get("State", {}).get("Name", "unknown")
                usage = identify_instance_usage(session, region, tags, eks_cache)
                iam_arn = instance.get("IamInstanceProfile", {}).get("Arn", "")

                record = {
                    "host_name": get_tag_value(tags, ["Name"])
                        or instance.get("PrivateDnsName")
                        or instance.get("InstanceId")
                        or "Unknown",
                    "instance_id": instance.get("InstanceId", "N/A"),
                    "state": state,
                    "region": region,
                    "availability_zone": instance.get("Placement", {}).get(
                        "AvailabilityZone", "N/A"
                    ),
                    "instance_type": instance.get("InstanceType", "N/A"),
                    "private_ip": instance.get("PrivateIpAddress", "N/A"),
                    "public_ip": instance.get("PublicIpAddress", "N/A"),
                    "private_dns": instance.get("PrivateDnsName", "N/A"),
                    "launch_time": launch_time,
                    "age": calculate_age(launch_time, current_time, state),
                    "environment": get_tag_value(
                        tags, ["Environment", "Env"]
                    ) or "N/A",
                    "owner": get_tag_value(
                        tags, ["Owner", "Team"]
                    ) or "N/A",
                    "project": get_tag_value(
                        tags, ["Project", "Application", "App", "Service"]
                    ) or "N/A",
                    "iam_profile": iam_arn.split("/")[-1] if iam_arn else "N/A",
                }
                record.update(usage)
                recent_instances.append(record)

    return recent_instances


# ============================================================
# TABLE REPORTS
# ============================================================

def print_summary_table(instances):
    headers = [
        "#", "Host Name", "Instance ID", "Type", "State", "Region", "AZ",
        "Launch Time (UTC)", "Age", "Environment", "Owner/Team", "Project"
    ]
    rows = []
    for number, item in enumerate(instances, 1):
        rows.append([
            number,
            item["host_name"],
            item["instance_id"],
            item["instance_type"],
            item["state"],
            item["region"],
            item["availability_zone"],
            format_datetime(item["launch_time"]).replace(" UTC", ""),
            item["age"],
            item["environment"],
            item["owner"],
            item["project"],
        ])
    print_table(headers, rows)


def print_usage_table(instances):
    headers = [
        "Instance ID", "Used By", "ASG", "EKS Cluster", "EKS Node Group",
        "ECS Cluster", "Beanstalk Env", "IAM Profile"
    ]
    rows = [[
        item["instance_id"],
        item["used_by"],
        item["autoscaling_group"],
        item["eks_cluster"],
        item["eks_nodegroup"],
        item["ecs_cluster"],
        item["beanstalk_environment"],
        item["iam_profile"],
    ] for item in instances]
    print_table(headers, rows)


def print_network_table(instances):
    headers = ["Instance ID", "Private IP", "Public IP", "Private DNS"]
    rows = [[
        item["instance_id"], item["private_ip"], item["public_ip"], item["private_dns"]
    ] for item in instances]
    print_table(headers, rows)


def print_region_summary(instances):
    counts = {}
    for item in instances:
        key = (item["region"], item["state"])
        counts[key] = counts.get(key, 0) + 1
    rows = [[region, state, count] for (region, state), count in sorted(counts.items())]
    print_table(["Region", "State", "Recent Instances"], rows)


# ============================================================
# MAIN
# ============================================================

def main():
    """Run the recent EC2 inventory report."""
    try:
        args = parse_arguments()
        session = create_aws_session(args.profile)
        account = get_account_information(session)
        current_time = datetime.now(timezone.utc)
        (
            start_time,
            end_time,
            range_description,
            input_timezone,
            active_filter_mode,
        ) = get_time_range(current_time, args)
        eks_cache = {}
        all_instances = []
        failed_regions = []

        print("=" * 120)
        print("RECENTLY ADDED AWS EC2 HOSTS")
        print("=" * 120)
        print(f"AWS account ID : {account['account_id']}")
        print(f"AWS identity   : {account['identity_arn']}")
        print(f"AWS profile    : {args.profile or 'Default credentials'}")
        print(f"Regions        : {', '.join(args.regions)}")
        print(f"Filter mode    : {active_filter_mode}")
        print(f"Selected range : {range_description}")
        print(
            f"From           : {format_in_timezone(start_time, input_timezone)} "
            f"({format_datetime(start_time)})"
        )
        print(
            f"To             : {format_in_timezone(end_time, input_timezone)} "
            f"({format_datetime(end_time)})"
        )

        for region in args.regions:
            print(f"Checking region: {region} ...")
            try:
                region_instances = get_recent_instances(
                    session,
                    region,
                    start_time,
                    end_time,
                    current_time,
                    eks_cache,
                )
                print(f"Found {len(region_instances)} recent instance(s) in {region}.")
                all_instances.extend(region_instances)
            except ClientError as error:
                details = error.response.get("Error", {})
                failed_regions.append(region)
                print(
                    f"WARNING: {region}: {details.get('Code', 'Unknown')} - "
                    f"{details.get('Message', str(error))}"
                )

        all_instances.sort(key=lambda item: item["launch_time"], reverse=True)

        if not all_instances:
            print("\n" + "=" * 120)
            print(
                f"No EC2 instances were launched in {', '.join(args.regions)} "
                f"during the selected range."
            )
            print(f"From: {format_in_timezone(start_time, input_timezone)}")
            print(f"To  : {format_in_timezone(end_time, input_timezone)}")
            if failed_regions:
                print("Regions not checked successfully: " + ", ".join(failed_regions))
            print("=" * 120)
            return

        print(f"\nTOTAL RECENTLY ADDED HOSTS: {len(all_instances)}")

        print("\n1. EC2 INSTANCE SUMMARY")
        print_summary_table(all_instances)

        print("\n2. SERVICE, EKS, ECS AND AUTO SCALING MAPPING")
        print_usage_table(all_instances)

        if SHOW_NETWORK_TABLE:
            print("\n3. NETWORK DETAILS")
            print_network_table(all_instances)

        print("\n4. REGION AND STATE SUMMARY")
        print_region_summary(all_instances)

        if failed_regions:
            print("\nWARNING: Regions not checked successfully: " + ", ".join(failed_regions))

        print("\n" + "=" * 120)
        print("REPORT COMPLETED SUCCESSFULLY")
        print("=" * 120)

    except ValueError as error:
        print(f"CONFIGURATION ERROR: {error}")
        sys.exit(1)
    except ProfileNotFound as error:
        print(f"AWS PROFILE ERROR: {error}")
        sys.exit(1)
    except NoCredentialsError:
        print("AWS CREDENTIAL ERROR: AWS credentials were not found.")
        print("Run 'aws configure', authenticate with AWS SSO, or set AWS_PROFILE.")
        sys.exit(1)
    except ClientError as error:
        print(f"AWS CLIENT ERROR: {error}")
        sys.exit(1)
    except BotoCoreError as error:
        print(f"AWS SDK ERROR: {error}")
        sys.exit(1)
    except Exception as error:
        print(f"UNEXPECTED ERROR: {type(error).__name__}: {error}")
        sys.exit(1)


if __name__ == "__main__":
    main()
