from __future__ import annotations

from html import escape
from pathlib import Path
from typing import Any, Dict, List


def format_metric_row(name: str, datapoints: List[Dict[str, Any]]) -> Dict[str, Any]:
    if not datapoints:
        return {"metric": name, "sum": 0, "avg": 0, "max": 0, "count": 0}

    total = sum((point.get("Sum") or 0) for point in datapoints)
    avg = sum((point.get("Average") or 0) for point in datapoints) / len(datapoints)
    maximum = max((point.get("Maximum") or 0) for point in datapoints)
    count = sum((point.get("SampleCount") or 0) for point in datapoints)
    return {"metric": name, "sum": round(total, 2), "avg": round(avg, 2), "max": round(maximum, 2), "count": round(count, 2)}


def generate_html_report(report: Dict[str, Any], output_path: str | None = None) -> str:
    summary = report.get("summary", {})
    metrics = report.get("metrics", {})
    api_name = report.get("api_name", "N/A")
    stage = report.get("stage", "N/A")
    resource = report.get("resource", "N/A")
    logs = report.get("logs", [])
    error = report.get("error")

    rows = []
    for metric_name in ["Count", "4XXError", "5XXError", "Latency", "IntegrationLatency"]:
        rows.append(format_metric_row(metric_name, metrics.get(metric_name, [])))

    log_rows = ""
    if logs:
        for log in logs[:10]:
            details = log.get("@message") or log.get("message") or "No message" 
            log_rows += f"<tr><td>{escape(str(details))[:400]}</td></tr>"
    else:
        log_rows = "<tr><td>No matching API Gateway 5xx logs were returned in the selected time range.</td></tr>"

    html = f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
      <meta charset="UTF-8" />
      <meta name="viewport" content="width=device-width, initial-scale=1.0" />
      <title>API Gateway 5XX RCA Report</title>
      <style>
        body {{ font-family: Arial, sans-serif; margin: 24px; background: #f4f7fb; color: #1f2937; }}
        .container {{ max-width: 1100px; margin: 0 auto; background: #fff; padding: 24px; border-radius: 12px; box-shadow: 0 4px 12px rgba(0,0,0,0.08); }}
        h1, h2 {{ margin-bottom: 12px; }}
        .summary {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin: 24px 0; }}
        .card {{ background: #eef4ff; border: 1px solid #d1ddf9; border-radius: 8px; padding: 16px; }}
        .card .label {{ font-size: 12px; color: #475569; text-transform: uppercase; letter-spacing: 0.05em; }}
        .card .value {{ font-size: 28px; font-weight: 700; margin-top: 8px; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 16px; }}
        th, td {{ border: 1px solid #dfe7ef; padding: 10px 12px; text-align: left; vertical-align: top; }}
        th {{ background: #f8fafc; }}
        .status {{ color: #b91c1c; font-weight: 700; }}
        pre {{ white-space: pre-wrap; word-break: break-word; }}
      </style>
    </head>
    <body>
      <div class="container">
        <h1>API Gateway 5XX RCA Report</h1>
        <p><strong>API Name:</strong> {escape(api_name)} | <strong>Stage:</strong> {escape(stage)} | <strong>Resource:</strong> {escape(resource)}</p>
        <p><strong>Time Window:</strong> {escape(report.get('start_time', 'N/A'))} to {escape(report.get('end_time', 'N/A'))}</p>

        {f'<p class="status">{escape(str(error))}</p>' if error else ''}

        <div class="summary">
          <div class="card"><div class="label">Total Requests</div><div class="value">{summary.get('total_requests', 0)}</div></div>
          <div class="card"><div class="label">5XX Count</div><div class="value">{summary.get('total_5xx', 0)}</div></div>
          <div class="card"><div class="label">5XX Rate</div><div class="value">{summary.get('five_xx_rate', 0)}%</div></div>
          <div class="card"><div class="label">4XX Count</div><div class="value">{summary.get('total_4xx', 0)}</div></div>
          <div class="card"><div class="label">Max Latency</div><div class="value">{summary.get('max_latency_ms', 0)} ms</div></div>
        </div>

        <h2>Metric Summary</h2>
        <table>
          <thead>
            <tr>
              <th>Metric</th>
              <th>Sum</th>
              <th>Average</th>
              <th>Max</th>
              <th>Sample Count</th>
            </tr>
          </thead>
          <tbody>
            {''.join(f'<tr><td>{escape(row["metric"])}</td><td>{row["sum"]}</td><td>{row["avg"]}</td><td>{row["max"]}</td><td>{row["count"]}</td></tr>' for row in rows)}
          </tbody>
        </table>

        <h2>Relevant API Gateway 5XX Log Entries</h2>
        <table>
          <thead><tr><th>Message</th></tr></thead>
          <tbody>{log_rows}</tbody>
        </table>
      </div>
    </body>
    </html>
    """

    if output_path:
        output_file = Path(output_path)
        output_file.parent.mkdir(parents=True, exist_ok=True)
        output_file.write_text(html, encoding="utf-8")

    return html
