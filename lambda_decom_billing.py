"""Find decommissioned Lambda functions (CloudTrail DeleteFunction) per region and report config, usage and estimated cost.

Usage:
  python lambda_decom_billing.py --profile mfa --regions us-east-1 us-east-2
  python lambda_decom_billing.py --functions us-east-1:groupManagementTest us-east-2:foo
"""
import argparse
import csv
import io
import json
import tarfile
import zipfile
from collections import defaultdict
from datetime import datetime, timedelta, timezone

import boto3
from botocore.exceptions import ClientError

# On-demand list prices, identical in us-east-1 and us-east-2 (free tier ignored)
PRICE_PER_REQUEST = 0.20 / 1_000_000
PRICE_GB_SECOND = {"x86_64": 0.0000166667, "arm64": 0.0000133334}
PRICE_LOG_INGEST_GB = 0.50
DEFAULT_MEMORY_MB = 128

BACKUP_BUCKET = "legacy-backup-econet-aws"

CONFIG_FIELDS = ["region", "functionName", "runtime", "handler", "memorySize", "timeout", "architectures",
                 "ephemeralStorage", "packageType", "codeSize", "role", "layers", "lastModified",
                 "deletedAt", "deletedBy", "configSource"]


def short_name(fn):
    # requestParameters.functionName may be a full ARN, optionally with a qualifier
    if fn.startswith("arn:"):
        parts = fn.split(":")
        return parts[6] if len(parts) > 6 else fn
    return fn.split(":")[0]


def discover_deleted(ct):
    deleted = {}
    for page in ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "DeleteFunction20150331"}]):
        for ev in page["Events"]:
            detail = json.loads(ev["CloudTrailEvent"])
            if detail.get("errorCode"):
                continue
            fn = (detail.get("requestParameters") or {}).get("functionName")
            if not fn:
                continue
            if (detail.get("requestParameters") or {}).get("qualifier"):
                continue  # version delete, not the function
            name = short_name(fn)
            # events come newest-first; keep the latest delete
            deleted.setdefault(name, (ev["EventTime"].isoformat(), ev.get("Username", "")))
    return deleted


def still_exists(lam, name):
    try:
        lam.get_function_configuration(FunctionName=name)
        return True
    except ClientError as e:
        if e.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise


def config_from_cloudtrail(ct, name):
    for page in ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "ResourceName", "AttributeValue": name}]):
        for ev in page["Events"]:
            if ev["EventName"].startswith(("UpdateFunctionConfiguration", "CreateFunction", "UpdateFunctionCode")):
                resp = json.loads(ev["CloudTrailEvent"]).get("responseElements") or {}
                if resp.get("memorySize"):
                    return resp
    return None


def _cfg_from_json_bytes(raw):
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    cfg = data.get("Configuration", data) if isinstance(data, dict) else None
    if isinstance(cfg, dict) and "MemorySize" in cfg:
        return {k[0].lower() + k[1:]: v for k, v in cfg.items()}
    return None


def _cfg_from_archive(body, key, name):
    if key.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(body)) as z:
            for n in z.namelist():
                if n.endswith(".json") and name in n:
                    cfg = _cfg_from_json_bytes(z.read(n))
                    if cfg and cfg.get("functionName") == name:
                        return cfg
    else:
        with tarfile.open(fileobj=io.BytesIO(body), mode="r:gz") as tar:
            for m in tar.getmembers():
                if m.isfile() and m.name.endswith(".json"):
                    cfg = _cfg_from_json_bytes(tar.extractfile(m).read())
                    if cfg and cfg.get("functionName", name) == name:
                        return cfg
    return None


class BackupIndex:
    def __init__(self, s3):
        self.s3 = s3
        self.keys = []
        self.cache = {}
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=BACKUP_BUCKET):
                self.keys += [o["Key"] for o in page.get("Contents", [])]
        except ClientError as e:
            print(f"Backup bucket not readable: {e}")

    def _body(self, key):
        if key not in self.cache:
            self.cache[key] = self.s3.get_object(Bucket=BACKUP_BUCKET, Key=key)["Body"].read()
        return self.cache[key]

    def find(self, name):
        direct = [k for k in self.keys if name in k and k.endswith((".json", ".tar.gz", ".zip"))]
        # per-function archives first, then bulk lambda backup zips
        bulk = [k for k in self.keys if "lambda-backups" in k and k.endswith(".zip") and k not in direct]
        for key in direct + bulk:
            try:
                body = self._body(key)
                cfg = (_cfg_from_json_bytes(body) if key.endswith(".json")
                       else _cfg_from_archive(body, key, name))
            except (ClientError, OSError, zipfile.BadZipFile, tarfile.TarError):
                continue
            if cfg:
                return cfg, f"s3://{BACKUP_BUCKET}/{key}"
        return None, None


def normalise_config(region, name, cfg, source, deleted):
    row = {f: "" for f in CONFIG_FIELDS}
    row.update(region=region, functionName=name, configSource=source,
               deletedAt=deleted[0], deletedBy=deleted[1])
    for f in CONFIG_FIELDS[2:13]:
        v = (cfg or {}).get(f, "")
        if f == "architectures":
            v = ",".join(v) if v else "x86_64"
        elif f == "ephemeralStorage" and isinstance(v, dict):
            v = v.get("size", "")
        elif f == "layers":
            v = ";".join(l.get("arn", "") if isinstance(l, dict) else str(l) for l in (v or []))
        row[f] = v
    return row


def fetch_metrics(cw, names, start, end):
    specs = [("AWS/Lambda", "Invocations"), ("AWS/Lambda", "Errors"), ("AWS/Lambda", "Throttles"),
             ("AWS/Lambda", "Duration"), ("AWS/Logs", "IncomingBytes")]
    queries, idx = [], {}
    for i, name in enumerate(names):
        for j, (ns, metric) in enumerate(specs):
            dim = ({"Name": "FunctionName", "Value": name} if ns == "AWS/Lambda"
                   else {"Name": "LogGroupName", "Value": f"/aws/lambda/{name}"})
            qid = f"m{i}_{j}"
            idx[qid] = (name, metric)
            queries.append({"Id": qid, "MetricStat": {
                "Metric": {"Namespace": ns, "MetricName": metric, "Dimensions": [dim]},
                "Period": 86400, "Stat": "Sum"}})

    out = defaultdict(lambda: defaultdict(float))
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


def cost_explorer_lambda(ce, region, start, end):
    resp = ce.get_cost_and_usage(
        TimePeriod={"Start": start.strftime("%Y-%m-%d"), "End": end.strftime("%Y-%m-%d")},
        Granularity="MONTHLY", Metrics=["UnblendedCost"],
        Filter={"And": [{"Dimensions": {"Key": "SERVICE", "Values": ["AWS Lambda"]}},
                        {"Dimensions": {"Key": "REGION", "Values": [region]}}]})
    return [{"region": region, "month": p["TimePeriod"]["Start"][:7],
             "lambdaUnblendedCostUSD": round(float(p["Total"]["UnblendedCost"]["Amount"]), 4)}
            for p in resp["ResultsByTime"]]


def write_csv(path, rows, fields):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def month_window(months):
    now = datetime.now(timezone.utc)
    end = (now.replace(day=1, hour=0, minute=0, second=0, microsecond=0) + timedelta(days=32)).replace(day=1)
    start = end
    for _ in range(months):
        start = (start - timedelta(days=1)).replace(day=1)
    return start, end, now


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", default="mfa")
    ap.add_argument("--regions", nargs="+", default=["us-east-1", "us-east-2"])
    ap.add_argument("--functions", nargs="*", help="explicit region:name list; skips CloudTrail discovery")
    ap.add_argument("--months", type=int, default=12, help="usage history window ending at current month")
    ap.add_argument("--include-recreated", action="store_true", help="keep functions that exist again")
    ap.add_argument("--out-prefix", default="decom_lambda")
    args = ap.parse_args()

    sess = boto3.Session(profile_name=args.profile)
    backups = BackupIndex(sess.client("s3"))
    start, end, now = month_window(args.months)

    targets = defaultdict(dict)  # region -> name -> (deletedAt, deletedBy)
    if args.functions:
        for item in args.functions:
            region, name = item.split(":", 1)
            targets[region][name] = ("", "")
    else:
        for region in args.regions:
            targets[region] = discover_deleted(sess.client("cloudtrail", region_name=region))
            print(f"{region}: {len(targets[region])} deleted functions found in CloudTrail (last 90 days)")

    config_rows, usage_rows, summary_rows = [], [], []
    for region, funcs in targets.items():
        ct = sess.client("cloudtrail", region_name=region)
        lam = sess.client("lambda", region_name=region)
        cw = sess.client("cloudwatch", region_name=region)

        names = []
        for name in sorted(funcs, key=str.lower):
            if not args.include_recreated and still_exists(lam, name):
                print(f"  skip {region}:{name} (exists again)")
                continue
            cfg, source = config_from_cloudtrail(ct, name), "cloudtrail"
            if not cfg:
                cfg, source = backups.find(name)
                source = source or f"not found (assumed {DEFAULT_MEMORY_MB} MB)"
            config_rows.append(normalise_config(region, name, cfg, source, funcs[name]))
            names.append(name)
            print(f"  {region}:{name:55} mem={config_rows[-1]['memorySize'] or '?':>5}  {source}")

        metrics = fetch_metrics(cw, names, start, min(end, now)) if names else {}
        cfg_by_name = {r["functionName"]: r for r in config_rows if r["region"] == region}
        for name in names:
            cfg = cfg_by_name[name]
            mem_gb = int(cfg["memorySize"] or DEFAULT_MEMORY_MB) / 1024
            arch = (cfg["architectures"] or "x86_64").split(",")[0]
            gb_price = PRICE_GB_SECOND.get(arch, PRICE_GB_SECOND["x86_64"])
            tot = defaultdict(float)
            active = 0
            for month in sorted(m for (n, m) in metrics if n == name):
                m = metrics[(name, month)]
                inv, dur = m["Invocations"], m["Duration"]
                gbs = dur / 1000 * mem_gb
                req_c, cmp_c = inv * PRICE_PER_REQUEST, gbs * gb_price
                log_c = m["IncomingBytes"] / 1024 ** 3 * PRICE_LOG_INGEST_GB
                active += inv > 0
                usage_rows.append({
                    "region": region, "functionName": name, "month": month, "invocations": int(inv),
                    "errors": int(m["Errors"]), "throttles": int(m["Throttles"]),
                    "avgDurationMs": round(dur / inv, 1) if inv else 0, "gbSeconds": round(gbs, 2),
                    "logIngestMB": round(m["IncomingBytes"] / 1024 ** 2, 3),
                    "estRequestUSD": round(req_c, 6), "estComputeUSD": round(cmp_c, 6),
                    "estLogsUSD": round(log_c, 6), "estTotalUSD": round(req_c + cmp_c + log_c, 6)})
                tot["inv"] += inv
                tot["err"] += m["Errors"]
                tot["cost"] += req_c + cmp_c + log_c
            summary_rows.append({
                "region": region, "functionName": name, "runtime": cfg["runtime"],
                "memoryMB": cfg["memorySize"] or f"{DEFAULT_MEMORY_MB}*", "timeoutSec": cfg["timeout"],
                "architecture": arch, "deletedAt": cfg["deletedAt"][:10], "deletedBy": cfg["deletedBy"],
                "monthsWithTraffic": active, "totalInvocations": int(tot["inv"]), "totalErrors": int(tot["err"]),
                "estTotalUSD": round(tot["cost"], 4),
                "estAvgMonthlyUSD": round(tot["cost"] / active, 4) if active else 0})

    p = args.out_prefix
    write_csv(f"{p}_config.csv", config_rows, CONFIG_FIELDS)
    if usage_rows:
        write_csv(f"{p}_monthly_usage.csv", usage_rows, list(usage_rows[0]))
    if summary_rows:
        write_csv(f"{p}_summary.csv", summary_rows, list(summary_rows[0]))

    ce_rows = []
    ce = sess.client("ce", region_name="us-east-1")
    for region in targets:
        try:
            ce_rows += cost_explorer_lambda(ce, region, start, now.replace(hour=0, minute=0, second=0, microsecond=0))
        except ClientError as e:
            print(f"Cost Explorer skipped for {region}: {e}")
    if ce_rows:
        write_csv(f"{p}_cost_explorer.csv", ce_rows, list(ce_rows[0]))

    print(f"\nWindow: {start:%Y-%m} .. {end:%Y-%m} (exclusive).  * = memory assumed")
    print(f"{'Region':10} {'Function':55} {'Mem':>5} {'Invocations':>12} {'Est$total':>10} {'Avg$/mo':>9}  Deleted")
    for r in sorted(summary_rows, key=lambda r: (r["region"], -r["estAvgMonthlyUSD"])):
        print(f"{r['region']:10} {r['functionName']:55} {r['memoryMB']:>5} {r['totalInvocations']:>12} "
              f"{r['estTotalUSD']:>10.4f} {r['estAvgMonthlyUSD']:>9.4f}  {r['deletedAt']}")
    for region in targets:
        rs = [r for r in summary_rows if r["region"] == region]
        print(f"{region}: {len(rs)} functions, est. monthly saving ${sum(r['estAvgMonthlyUSD'] for r in rs):.4f}")
    print(f"TOTAL: est. monthly saving ${sum(r['estAvgMonthlyUSD'] for r in summary_rows):.4f}")


if __name__ == "__main__":
    main()
