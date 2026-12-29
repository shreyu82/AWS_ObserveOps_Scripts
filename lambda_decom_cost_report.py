"""Configuration, invocation and estimated cost report for decommissioned Lambdas (CLBD-16715)."""
import argparse
import csv
import io
import json
import tarfile
from collections import defaultdict
from datetime import datetime, timedelta, timezone

import boto3

FUNCTIONS = [
    "autopoll_lambdas",
    "ConfigurationAuditLogsTest",
    "groupManagementTest",
    "otaWrapperTest",
    "PartnerActivityAuditLogsTest",
    "partnersWrapperTest",
    "productsWrapperTest",
    "UserActivityAuditLogsTest",
]

# us-east-1 on-demand prices (free tier ignored)
PRICE_PER_REQUEST = 0.20 / 1_000_000
PRICE_GB_SECOND = {"x86_64": 0.0000166667, "arm64": 0.0000133334}
PRICE_LOG_INGEST_GB = 0.50

BACKUP_BUCKET = "legacy-backup-econet-aws"
BACKUP_PREFIX = "phase3/"

CONFIG_FIELDS = ["functionName", "runtime", "handler", "memorySize", "timeout", "architectures",
                 "ephemeralStorage", "packageType", "codeSize", "role", "layers", "lastModified", "source"]


def config_from_cloudtrail(ct, name):
    deleted_at, deleted_by = None, None
    paginator = ct.get_paginator("lookup_events")
    for page in paginator.paginate(LookupAttributes=[{"AttributeKey": "ResourceName", "AttributeValue": name}]):
        for ev in page["Events"]:
            en = ev["EventName"]
            if en.startswith("DeleteFunction") and not deleted_at:
                deleted_at, deleted_by = ev["EventTime"].isoformat(), ev.get("Username")
            if en.startswith(("UpdateFunctionConfiguration", "CreateFunction", "UpdateFunctionCode")):
                resp = json.loads(ev["CloudTrailEvent"]).get("responseElements") or {}
                if resp.get("memorySize"):
                    return resp, deleted_at, deleted_by
    return None, deleted_at, deleted_by


def config_from_backup(s3, name):
    objs = s3.list_objects_v2(Bucket=BACKUP_BUCKET, Prefix=f"{BACKUP_PREFIX}lambda-{name}-").get("Contents", [])
    if not objs:
        return None
    key = sorted(objs, key=lambda o: o["LastModified"])[-1]["Key"]
    body = s3.get_object(Bucket=BACKUP_BUCKET, Key=key)["Body"].read()
    with tarfile.open(fileobj=io.BytesIO(body), mode="r:gz") as tar:
        for m in tar.getmembers():
            if not (m.isfile() and m.name.endswith(".json")):
                continue
            try:
                data = json.load(tar.extractfile(m))
            except ValueError:
                continue
            cfg = data.get("Configuration", data) if isinstance(data, dict) else None
            if isinstance(cfg, dict) and "MemorySize" in cfg:
                # normalise get-function (PascalCase) to CloudTrail (camelCase) keys
                return {k[0].lower() + k[1:]: v for k, v in cfg.items()} | {"_backupKey": key}
    return None


def normalise_config(name, cfg, source):
    row = {f: "" for f in CONFIG_FIELDS}
    row.update(functionName=name, source=source)
    if not cfg:
        return row
    for f in CONFIG_FIELDS[:-1]:
        v = cfg.get(f, "")
        if f == "architectures":
            v = ",".join(v) if v else "x86_64"
        elif f == "ephemeralStorage" and isinstance(v, dict):
            v = v.get("size", "")
        elif f == "layers":
            v = ";".join(l.get("arn", "") if isinstance(l, dict) else str(l) for l in (v or []))
        row[f] = v
    return row


def fetch_metrics(cw, names, start, end):
    queries, idx = [], {}
    specs = [("AWS/Lambda", "Invocations", "Sum"), ("AWS/Lambda", "Errors", "Sum"),
             ("AWS/Lambda", "Throttles", "Sum"), ("AWS/Lambda", "Duration", "Sum"),
             ("AWS/Logs", "IncomingBytes", "Sum")]
    for i, name in enumerate(names):
        for j, (ns, metric, stat) in enumerate(specs):
            dim = ({"Name": "FunctionName", "Value": name} if ns == "AWS/Lambda"
                   else {"Name": "LogGroupName", "Value": f"/aws/lambda/{name}"})
            qid = f"m{i}_{j}"
            idx[qid] = (name, metric)
            queries.append({"Id": qid, "MetricStat": {
                "Metric": {"Namespace": ns, "MetricName": metric, "Dimensions": [dim]},
                "Period": 86400, "Stat": stat}})

    out = defaultdict(lambda: defaultdict(float))  # (name, month) -> metric -> value
    for chunk in range(0, len(queries), 500):
        token = None
        while True:
            kw = {"MetricDataQueries": queries[chunk:chunk + 500], "StartTime": start, "EndTime": end}
            if token:
                kw["NextToken"] = token
            resp = cw.get_metric_data(**kw)
            for r in resp["MetricDataResults"]:
                name, metric = idx[r["Id"]]
                for ts, val in zip(r["Timestamps"], r["Values"]):
                    out[(name, ts.strftime("%Y-%m"))][metric] += val
            token = resp.get("NextToken")
            if not token:
                break
    return out


def cost_explorer_lambda(ce, start, end):
    rows = []
    resp = ce.get_cost_and_usage(
        TimePeriod={"Start": start.strftime("%Y-%m-%d"), "End": end.strftime("%Y-%m-%d")},
        Granularity="MONTHLY", Metrics=["UnblendedCost"],
        Filter={"And": [{"Dimensions": {"Key": "SERVICE", "Values": ["AWS Lambda"]}},
                        {"Dimensions": {"Key": "REGION", "Values": ["us-east-1"]}}]},
        GroupBy=[{"Type": "TAG", "Key": "Environment"}])
    for period in resp["ResultsByTime"]:
        for g in period["Groups"]:
            rows.append({"month": period["TimePeriod"]["Start"][:7],
                         "environmentTag": g["Keys"][0].split("$", 1)[-1] or "(untagged)",
                         "unblendedCostUSD": round(float(g["Metrics"]["UnblendedCost"]["Amount"]), 4)})
    return rows


def write_csv(path, rows, fields):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", default="mfa")
    ap.add_argument("--region", default="us-east-1")
    ap.add_argument("--months", type=int, default=12, help="history window ending at the current month")
    ap.add_argument("--functions", nargs="*", default=FUNCTIONS)
    ap.add_argument("--out-prefix", default="clbd16715")
    args = ap.parse_args()

    sess = boto3.Session(profile_name=args.profile, region_name=args.region)
    ct, s3, cw, ce = (sess.client(s) for s in ("cloudtrail", "s3", "cloudwatch", "ce"))

    now = datetime.now(timezone.utc)
    end = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0) + timedelta(days=32)
    end = end.replace(day=1)
    start = end
    for _ in range(args.months):
        start = (start - timedelta(days=1)).replace(day=1)

    configs, meta = {}, {}
    for name in args.functions:
        cfg, deleted_at, deleted_by = config_from_cloudtrail(ct, name)
        source = "cloudtrail"
        if not cfg:
            cfg = config_from_backup(s3, name)
            source = f"s3://{BACKUP_BUCKET}/{cfg['_backupKey']}" if cfg else "not found"
        configs[name] = normalise_config(name, cfg, source)
        meta[name] = (deleted_at, deleted_by)
        print(f"config  {name:32} mem={configs[name]['memorySize'] or '?':>5}  src={source}")

    metrics = fetch_metrics(cw, args.functions, start, min(end, now))

    usage_rows, summary_rows = [], []
    for name in args.functions:
        cfg = configs[name]
        mem_gb = (int(cfg["memorySize"]) if cfg["memorySize"] else 128) / 1024
        arch = (cfg["architectures"] or "x86_64").split(",")[0]
        months = sorted(m for (n, m) in metrics if n == name)
        totals = defaultdict(float)
        active = 0
        for month in months:
            m = metrics[(name, month)]
            inv, dur = m["Invocations"], m["Duration"]
            gbs = dur / 1000 * mem_gb
            req_cost = inv * PRICE_PER_REQUEST
            cmp_cost = gbs * PRICE_GB_SECOND.get(arch, PRICE_GB_SECOND["x86_64"])
            log_cost = m["IncomingBytes"] / 1024 ** 3 * PRICE_LOG_INGEST_GB
            total = req_cost + cmp_cost + log_cost
            active += inv > 0
            usage_rows.append({
                "functionName": name, "month": month, "invocations": int(inv),
                "errors": int(m["Errors"]), "throttles": int(m["Throttles"]),
                "avgDurationMs": round(dur / inv, 1) if inv else 0, "gbSeconds": round(gbs, 2),
                "logIngestMB": round(m["IncomingBytes"] / 1024 ** 2, 3),
                "estRequestUSD": round(req_cost, 6), "estComputeUSD": round(cmp_cost, 6),
                "estLogsUSD": round(log_cost, 6), "estTotalUSD": round(total, 6)})
            for k, v in (("inv", inv), ("err", m["Errors"]), ("cost", total)):
                totals[k] += v
        summary_rows.append({
            "functionName": name, "memoryMB": cfg["memorySize"], "runtime": cfg["runtime"],
            "architecture": arch, "timeoutSec": cfg["timeout"],
            "deletedAt": meta[name][0] or "", "deletedBy": meta[name][1] or "",
            "monthsWithTraffic": active, "totalInvocations": int(totals["inv"]),
            "totalErrors": int(totals["err"]), "estTotalUSD": round(totals["cost"], 4),
            "estAvgMonthlyUSD": round(totals["cost"] / active, 4) if active else 0})

    p = args.out_prefix
    write_csv(f"{p}_lambda_config.csv", list(configs.values()), CONFIG_FIELDS)
    write_csv(f"{p}_lambda_monthly_usage.csv", usage_rows, list(usage_rows[0]) if usage_rows else ["functionName"])
    write_csv(f"{p}_lambda_summary.csv", summary_rows, list(summary_rows[0]))

    try:
        ce_rows = cost_explorer_lambda(ce, start, min(end, now.replace(hour=0, minute=0, second=0, microsecond=0)))
        write_csv(f"{p}_cost_explorer_lambda_us-east-1.csv", ce_rows, ["month", "environmentTag", "unblendedCostUSD"])
    except Exception as e:  # CE permissions are often missing
        print(f"Cost Explorer skipped: {e}")

    print(f"\nWindow: {start:%Y-%m} .. {end:%Y-%m} (exclusive)")
    print(f"{'Function':32} {'Mem':>5} {'Invocations':>12} {'Errors':>7} {'EstTotal$':>10} {'Avg$/mo':>9}  Deleted")
    for r in summary_rows:
        print(f"{r['functionName']:32} {r['memoryMB'] or '?':>5} {r['totalInvocations']:>12} {r['totalErrors']:>7} "
              f"{r['estTotalUSD']:>10.4f} {r['estAvgMonthlyUSD']:>9.4f}  {r['deletedAt'][:10]}")
    grand = sum(r["estAvgMonthlyUSD"] for r in summary_rows)
    print(f"\nEstimated combined monthly saving (Lambda requests + compute + log ingestion): ${grand:.4f}")


if __name__ == "__main__":
    main()
