import boto3
import argparse
from datetime import datetime, timedelta

ce = boto3.client("ce")
cloudtrail = boto3.client("cloudtrail")


def get_daily_costs(start_date, end_date):

    response = ce.get_cost_and_usage(
        TimePeriod={
            "Start": start_date,
            "End": end_date
        },
        Granularity="DAILY",
        Metrics=["UnblendedCost"],
        GroupBy=[
            {
                "Type": "DIMENSION",
                "Key": "SERVICE"
            }
        ]
    )

    return response


def parse_costs(response):

    results = {}

    for day in response["ResultsByTime"]:
        date = day["TimePeriod"]["Start"]

        results[date] = {}

        for grp in day["Groups"]:
            service = grp["Keys"][0]
            cost = float(
                grp["Metrics"]["UnblendedCost"]["Amount"]
            )

            results[date][service] = cost

    return results


def compare_days(costs):

    dates = sorted(costs.keys())

    if len(dates) < 2:
        raise Exception("Need minimum 2 days data")

    prev_day = dates[-2]
    curr_day = dates[-1]

    comparison = []

    all_services = set(
        list(costs[prev_day].keys()) +
        list(costs[curr_day].keys())
    )

    for service in all_services:

        old = costs[prev_day].get(service, 0)
        new = costs[curr_day].get(service, 0)

        diff = new - old

        if diff > 0:
            comparison.append({
                "service": service,
                "old": old,
                "new": new,
                "increase": diff
            })

    comparison.sort(
        key=lambda x: x["increase"],
        reverse=True
    )

    return prev_day, curr_day, comparison


def get_cloudtrail_events(days=2):

    start_time = datetime.utcnow() - timedelta(days=days)

    response = cloudtrail.lookup_events(
        StartTime=start_time,
        MaxResults=50
    )

    interesting_events = []

    target_events = [
        "RunInstances",
        "CreateFunction",
        "CreateDBInstance",
        "CreateLoadBalancer",
        "CreateCluster",
        "CreateNodegroup"
    ]

    for event in response["Events"]:

        if event["EventName"] in target_events:

            interesting_events.append({
                "Time": str(event["EventTime"]),
                "User": event.get("Username", "Unknown"),
                "Event": event["EventName"]
            })

    return interesting_events


def build_rca(prev_day,
              curr_day,
              comparison,
              cloudtrail_events):

    total_increase = sum(
        x["increase"]
        for x in comparison
    )

    rca = []

    rca.append(
        f"Daily AWS spend increased by "
        f"${total_increase:.2f}"
    )

    if comparison:

        top = comparison[0]

        rca.append(
            f"Top contributor: "
            f"{top['service']} "
            f"(+${top['increase']:.2f})"
        )

    if cloudtrail_events:

        rca.append(
            f"{len(cloudtrail_events)} infrastructure "
            f"creation/modification events were detected."
        )

    return "\n".join(rca)


def remediation(service):

    recommendations = {

        "Amazon Elastic Compute Cloud - Compute": [
            "Review instance sizing",
            "Stop unused instances",
            "Apply Savings Plans"
        ],

        "Amazon Elastic Kubernetes Service": [
            "Review node count",
            "Remove idle nodes",
            "Review pod requests"
        ],

        "AWS Lambda": [
            "Review duration",
            "Check retry storms",
            "Tune memory"
        ],

        "Amazon Relational Database Service": [
            "Rightsize database",
            "Review storage growth",
            "Check backups"
        ]
    }

    return recommendations.get(
        service,
        ["Review resource utilization"]
    )


def generate_html(
        output,
        prev_day,
        curr_day,
        comparison,
        cloudtrail_events,
        rca_text):

    html = f"""
    <html>
    <head>
    <title>AWS Billing RCA</title>

    <style>
    body {{
        font-family: Arial;
        margin:20px;
    }}

    table {{
        border-collapse: collapse;
        width:100%;
    }}

    th,td {{
        border:1px solid #ccc;
        padding:8px;
    }}

    th {{
        background:#1f4e78;
        color:white;
    }}
    </style>

    </head>
    <body>

    <h1>AWS Billing RCA Report</h1>

    <h2>Executive Summary</h2>

    <pre>{rca_text}</pre>

    <h2>Cost Comparison</h2>

    <table>

    <tr>
      <th>Service</th>
      <th>{prev_day}</th>
      <th>{curr_day}</th>
      <th>Increase</th>
    </tr>
    """

    for row in comparison:

        html += f"""
        <tr>
            <td>{row['service']}</td>
            <td>${row['old']:.2f}</td>
            <td>${row['new']:.2f}</td>
            <td>${row['increase']:.2f}</td>
        </tr>
        """

    html += """
    </table>

    <h2>CloudTrail Findings</h2>

    <table>
    <tr>
       <th>Time</th>
       <th>User</th>
       <th>Event</th>
    </tr>
    """

    for event in cloudtrail_events:

        html += f"""
        <tr>
           <td>{event['Time']}</td>
           <td>{event['User']}</td>
           <td>{event['Event']}</td>
        </tr>
        """

    html += "</table>"

    html += "<h2>Recommendations</h2>"

    for row in comparison[:5]:

        html += f"<h3>{row['service']}</h3><ul>"

        for rec in remediation(
                row['service']):

            html += f"<li>{rec}</li>"

        html += "</ul>"

    html += """
    </body>
    </html>
    """

    with open(output, "w", encoding="utf-8") as f:
        f.write(html)


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--output",
        default="aws_billing_rca.html"
    )

    args = parser.parse_args()

    end_date = datetime.utcnow().date()

    start_date = end_date - timedelta(days=3)

    response = get_daily_costs(
        str(start_date),
        str(end_date)
    )

    costs = parse_costs(response)

    prev_day, curr_day, comparison = compare_days(costs)

    cloudtrail_events = get_cloudtrail_events()

    rca_text = build_rca(
        prev_day,
        curr_day,
        comparison,
        cloudtrail_events
    )

    generate_html(
        args.output,
        prev_day,
        curr_day,
        comparison,
        cloudtrail_events,
        rca_text
    )

    print(f"Report Generated: {args.output}")


if __name__ == "__main__":
    main()