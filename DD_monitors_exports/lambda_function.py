import os
import json
import boto3
import requests
from datetime import datetime
from dotenv import load_dotenv

DD_SITE = os.environ.get("DD_SITE", "datadoghq.com")
DD_API_KEY = os.environ["DD_API_KEY"].strip()
DD_APP_KEY = os.environ["DD_APP_KEY"].strip()

S3_BUCKET = os.environ["S3_BUCKET_NAME"]
S3_PREFIX = os.environ.get("S3_PREFIX", "datadog-monitors")

BASE_URL = f"https://api.{DD_SITE}"

HEADERS = {
    "DD-API-KEY": DD_API_KEY,
    "DD-APPLICATION-KEY": DD_APP_KEY,
    "Content-Type": "application/json"
}

s3 = boto3.client("s3")


def get_all_monitors():
    url = f"{BASE_URL}/api/v1/monitor"
    response = requests.get(url, headers=HEADERS, timeout=60)
    response.raise_for_status()
    return response.json()


def get_monitor_details(monitor_id):
    url = f"{BASE_URL}/api/v1/monitor/{monitor_id}"
    response = requests.get(url, headers=HEADERS, timeout=60)
    response.raise_for_status()
    return response.json()


def lambda_handler(event, context):

    try:

        monitor_list = get_all_monitors()

        total_monitors = len(monitor_list)

        monitor_details = []

        for index, monitor in enumerate(monitor_list, start=1):

            monitor_id = monitor["id"]

            try:
                print(
                    f"[{index}/{total_monitors}] Fetching monitor {monitor_id}"
                )

                details = get_monitor_details(monitor_id)
                monitor_details.append(details)

            except Exception as e:
                print(
                    f"Failed to fetch monitor {monitor_id}: {str(e)}"
                )

        timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")

        s3_key = (
            f"{S3_PREFIX}/datadog_monitors_backup_{timestamp}.json"
        )

        json_content = json.dumps(
            monitor_details,
            indent=2,
            default=str
        )

        s3.put_object(
            Bucket=S3_BUCKET,
            Key=s3_key,
            Body=json_content.encode("utf-8"),
            ContentType="application/json"
        )

        return {
            "statusCode": 200,
            "body": json.dumps({
                "message": "Export completed successfully",
                "total_monitors_found": total_monitors,
                "total_monitors_exported": len(monitor_details),
                "bucket": S3_BUCKET,
                "s3_key": s3_key
            })
        }

    except Exception as e:

        print(f"ERROR: {str(e)}")

        return {
            "statusCode": 500,
            "body": json.dumps({
                "error": str(e)
            })
        }