#!/usr/bin/env python3
"""
demandresponse API RCA generator -> RCA.md + report.html + data/*.json|csv (secrets masked)

Usage:
  python demandresponse_rca.py --env prod    --start "2026-10-12 00:00" --end "2026-10-19 23:59" --profile prod
  python demandresponse_rca.py --env staging --start "2026-10-14 17:30" --end "2026-10-16 08:30" --profile staging
Overrides: --region --api-id --stage --lambda --access-log --path --tz (input tz, default +00:00 = UTC)
"""
import argparse, json, csv, os, re, sys, time, html, statistics, threading, webbrowser, datetime as dt
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

ENVS = {
    "staging": {"region": "us-east-1", "domain": "dr-staging.rheemconnect.com", "api_id": "ki5y0q7s7c",
                "stage": "stage", "lambda": "demandresponse",
                "access_log": "/aws/apigateway/rest/us-east-1/ki5y0q7s7c/stage"},
    "prod":    {"region": "us-east-2", "domain": "dr.rheemconnect.com", "api_id": "juxstt0e72",
                "stage": "production", "lambda": "demandresponse",
                "access_log": "DemandResponseProductionAccessLog"},
}

p = argparse.ArgumentParser()
p.add_argument("--env", default="prod", choices=list(ENVS))
p.add_argument("--start", required=True); p.add_argument("--end", required=True)
p.add_argument("--tz", default="+00:00", help="timezone of --start/--end (default UTC)")
p.add_argument("--profile"); p.add_argument("--region"); p.add_argument("--api-id"); p.add_argument("--stage")
p.add_argument("--lambda", dest="lambda_fn"); p.add_argument("--access-log")
p.add_argument("--path", default="/partnerLocations")
p.add_argument("--slow-ms", type=int, default=10000)
p.add_argument("--no-open", action="store_true")
p.add_argument("--query-timeout", type=int, default=120, help="Logs Insights timeout per query in seconds")
p.add_argument("--log-workers", type=int, default=4, help="Concurrent Logs Insights queries (1-10)")
a = p.parse_args()

E = dict(ENVS[a.env])
for k in ("region", "api_id", "stage", "access_log"):
    if getattr(a, k):
        E[k] = getattr(a, k)
if a.lambda_fn:
    E["lambda"] = a.lambda_fn

UTC = dt.timezone.utc
sg = 1 if a.tz[0] == "+" else -1
hh, mm = map(int, a.tz[1:].split(":"))
TZD = sg * dt.timedelta(hours=hh, minutes=mm)
START = (dt.datetime.strptime(a.start, "%Y-%m-%d %H:%M") - TZD).replace(tzinfo=UTC)
END = (dt.datetime.strptime(a.end, "%Y-%m-%d %H:%M") - TZD).replace(tzinfo=UTC)
DAYS = max((END - START).total_seconds() / 86400, 1 / 24)

cfg = Config(retries={"max_attempts": 10, "mode": "adaptive"}, max_pool_connections=30, read_timeout=60)
S = boto3.Session(profile_name=a.profile, region_name=E["region"])
logs, cw, lam, apigw = (S.client(x, config=cfg) for x in ("logs", "cloudwatch", "lambda", "apigateway"))

FN, LG, AL = E["lambda"], f"/aws/lambda/{E['lambda']}", E["access_log"]
OUT = f"rca_{a.env}_{dt.datetime.now():%Y%m%d_%H%M}"
os.makedirs(f"{OUT}/data", exist_ok=True)
T0 = time.time()
print(f"Env {a.env} | {E['region']} | API {E['api_id']}/{E['stage']} | Lambda {FN}\n"
      f"Window UTC {START:%Y-%m-%d %H:%M} -> {END:%Y-%m-%d %H:%M} | Output ./{OUT}\n")

# ---------------- helpers ----------------
MASKS = [
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9\-_.=+/]{6,}"), r"\1***MASKED***"),
    (re.compile(r'(?i)((?:RC_)?SYSTEM_(?:KEY|SECRET)["\']?\s*[:=]\s*["\']?)[^"\',\s}]+'), r"\1***MASKED***"),
    (re.compile(r'(?i)((?:password|secret|x-api-key|apikey|access_token|id_token)["\']?\s*[:=]\s*["\']?)[^"\',\s}]{4,}'),
     r"\1***MASKED***"),
]
def mask(v):
    if isinstance(v, str):
        v = v.replace("\ufeff", "")
        for rx, rep in MASKS:
            v = rx.sub(rep, v)
    return v

def save(name, data):
    data = json.loads(json.dumps(data, default=str))
    data = [{k: mask(v) for k, v in r.items()} for r in data] if isinstance(data, list) and data and isinstance(data[0], dict) else data
    with open(f"{OUT}/data/{name}.json", "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    if isinstance(data, list) and data and isinstance(data[0], dict):
        with open(f"{OUT}/data/{name}.csv", "w", newline="", encoding="utf-8-sig", errors="replace") as f:
            w = csv.DictWriter(f, fieldnames=sorted({k for r in data for k in r})); w.writeheader(); w.writerows(data)

def num(v, d=0.0):
    try: return float(v)
    except (TypeError, ValueError): return d

def pts(s):
    for fmt, n in (("%Y-%m-%d %H:%M:%S.%f", 23), ("%Y-%m-%d %H:%M:%S", 19)):
        try: return dt.datetime.strptime(str(s)[:n], fmt).replace(tzinfo=UTC)
        except ValueError: pass
    return None

def fmtn(v, d=0): return f"{v:,.{d}f}" if isinstance(v, (int, float)) else "n/a"
def rng(vals, d=0, scale=1):
    vals = [v / scale for v in vals if v is not None]
    if not vals: return "n/a"
    lo, hi = min(vals), max(vals)
    return f"{lo:,.{d}f}" if round(lo, d) == round(hi, d) else f"{lo:,.{d}f}–{hi:,.{d}f}"

SCANNED, LOCK = [0.0], threading.Lock()
EXISTS = {}
def exists(g):
    if g not in EXISTS:
        try: EXISTS[g] = any(x["logGroupName"] == g for x in logs.describe_log_groups(logGroupNamePrefix=g)["logGroups"])
        except ClientError: EXISTS[g] = False
        if not EXISTS[g]: print(f"  ⚠ log group not found: {g}")
    return EXISTS[g]

def q(group, query, start=None, end=None, limit=10000):
    if not group or not exists(group): return []
    st, en = start or START, end or END
    try:
        qid = logs.start_query(logGroupName=group, startTime=int(st.timestamp()), endTime=int(en.timestamp()),
                               queryString=query, limit=limit)["queryId"]
    except ClientError as e:
        print(f"  ⚠ query error: {e.response['Error']['Message'][:160]}"); return []
    t = time.time()
    while True:
        r = logs.get_query_results(queryId=qid)
        if r["status"] not in ("Scheduled", "Running"): break
        elapsed = time.time() - t
        if elapsed > a.query_timeout:
            logs.stop_query(queryId=qid); print(f"  ⚠ query timeout: cancelled after {a.query_timeout}s"); return []
        if int(elapsed) > 0 and int(elapsed) % 15 == 0:
            print(f"    {group}: query {r['status']} ({int(elapsed)}s)", flush=True)
        time.sleep(1.5)
    with LOCK: SCANNED[0] += r.get("statistics", {}).get("bytesScanned", 0)
    return [{f["field"]: f["value"] for f in row if f["field"] != "@ptr"} for row in r["results"]]

def run(jobs, workers=None):
    workers = max(1, min(workers or a.log_workers, 10))
    print(f"  running {len(jobs)} queries with {workers} workers; timeout={a.query_timeout}s/query", flush=True)
    res = {}
    with ThreadPoolExecutor(workers) as ex:
        futs = {k: ex.submit(q, *v) if isinstance(v, tuple) else ex.submit(q, *v["args"], **v.get("kw", {}))
                for k, v in jobs.items()}
        for k, f in futs.items():
            try: res[k] = f.result()
            except Exception as e: print(f"  ⚠ {k}: {e}"); res[k] = []
            save(k, res[k])
    return res

# ---------------- 1. config + metrics ----------------
print("[1] Lambda config + CloudWatch metrics")
LC = {}
try: LC = lam.get_function_configuration(FunctionName=FN)
except ClientError as e: print("  ⚠", e)
api_name = E["api_id"]
try: api_name = apigw.get_rest_api(restApiId=E["api_id"])["name"]
except ClientError: pass

def msum(ns, name, dims, stat="Sum", period=3600):
    try:
        r = cw.get_metric_statistics(Namespace=ns, MetricName=name, Dimensions=dims, StartTime=START, EndTime=END,
                                     Period=period, Statistics=[stat])
        return sorted([(d["Timestamp"], d[stat]) for d in r["Datapoints"]])
    except ClientError as e:
        print("  ⚠", e); return []
dfn = [{"Name": "FunctionName", "Value": FN}]
dapi = [{"Name": "ApiName", "Value": api_name}, {"Name": "Stage", "Value": E["stage"]}]
MET = {"inv": msum("AWS/Lambda", "Invocations", dfn), "err": msum("AWS/Lambda", "Errors", dfn),
       "thr": msum("AWS/Lambda", "Throttles", dfn), "api5xx": msum("AWS/ApiGateway", "5XXError", dapi),
       "apicount": msum("AWS/ApiGateway", "Count", dapi)}
save("metrics_hourly", {k: [{"time": t, "value": v} for t, v in s] for k, s in MET.items()})
tot = {k: sum(v for _, v in s) for k, s in MET.items()}
err_per_hour = [v for _, v in MET["err"]]

# ---------------- 2. Logs Insights phase 1 ----------------
print("[2] Logs Insights (parallel)")
SL = a.slow_ms
PAT = {
    "something_wrong": r"/Something went wrong/",
    "invalid_token": r"/(?i)invalid token/",
    "not_registered": r"/(?i)not registered as demand response partner/",
    "status_str": r"/statusCode\W{1,5}'\d{3}'/",
    "status_num": r"/statusCode\W{1,3}\d{3}/",
    "stack_trace": r"/(?i)(Traceback|errorType|\n\s+at\s)/",
    "bearer": r"/(?i)bearer\s+[A-Za-z0-9\-_.]{10,}/",
    "SYSTEM_KEY": r"/SYSTEM_KEY/", "SYSTEM_SECRET": r"/SYSTEM_SECRET/",
    "RC_SYSTEM_KEY": r"/RC_SYSTEM_KEY/", "RC_SYSTEM_SECRET": r"/RC_SYSTEM_SECRET/",
    "event_dump": r'/"httpMethod"/',
}
ST = r'parse @message /"status"\s*:\s*"?(?<st>\d{3})/ '
J1 = {
    "l_overall": (LG, 'filter @type="REPORT" | stats count() as inv, avg(@duration) as avg_ms, pct(@duration,99) as p99_ms, '
                      'max(@duration) as max_ms, max(@maxMemoryUsed/1000/1000) as max_mem_mb, max(@memorySize/1000/1000) as mem_mb'),
    "l_slow_5m": (LG, f'filter @type="REPORT" and @duration > {SL} | stats count() as slow, max(@duration) as max_ms '
                      f'by bin(5m) as t | sort slow desc | limit 500'),
    "l_over29": (LG, 'filter @type="REPORT" and @duration > 29000 | stats count() as n'),
    "l_near29": (LG, 'filter @type="REPORT" and @duration >= 29000 and @duration <= 30500 | stats count() as n'),
    "l_top_slow": (LG, 'filter @type="REPORT" | sort @duration desc | fields @timestamp, @requestId, @duration, '
                       '@maxMemoryUsed/1000/1000 as mem_mb | limit 30'),
    "l_cold_5m": (LG, 'filter @type="REPORT" and ispresent(@initDuration) | stats count() as cold, avg(@initDuration) as '
                      'init_avg, max(@initDuration) as init_max by bin(5m) as t | sort cold desc | limit 20'),
    "l_timeouts": (LG, 'filter @message like /Task timed out/ | stats count() as n'),
    "l_invalid_5m": (LG, f'filter @message like {PAT["invalid_token"]} | stats count() as n by bin(5m) as t | limit 10000'),
    "l_version": (LG, 'fields @logStream | sort @timestamp desc | limit 1'),
    "l_500_sample": (LG, f'filter @message like {PAT["something_wrong"]} | fields @timestamp, @requestId, @message | limit 5'),
    "a_per_min": (AL, 'stats count() as n by bin(1m) as t | limit 10000'),
    "a_status": (AL, ST + '| filter ispresent(st) | stats count() as n by st | sort st asc'),
    "a_504_5m": (AL, ST + '| filter st = "504" | stats count() as n by bin(5m) as t | sort n desc | limit 100'),
    "a_504_samples": (AL, ST + '| filter st = "504" | fields @timestamp, @message | sort @timestamp desc | limit 200'),
    "a_clients": (AL, r'parse @message /"ip"\s*:\s*"(?<ip>[^"]+)"/ | parse @message /"userAgent"\s*:\s*"(?<ua>[^"]*)"/ '
                      r'| stats count() as n by ip, ua | sort n desc | limit 20'),
    "a_resp_len": (AL, f'filter @message like "{a.path}" | parse @message /"responseLength"\\s*:\\s*"?(?<len>\\d+)/ '
                       f'| filter ispresent(len) | fields len | limit 10000'),
}
for k, rx in PAT.items():
    J1[f"p_{k}"] = (LG, f"filter @message like {rx} | stats count() as n, earliest(@timestamp) as first, latest(@timestamp) as last")
R = run(J1)
P = {k: int(num((R.get(f"p_{k}") or [{}])[0].get("n"))) for k in PAT}
O = (R["l_overall"] or [{}])[0]

# ---------------- 3. phase 2 (depends on phase 1) ----------------
print("[3] Deep-dive: slow requests, 504 correlation, peak clients")
J2 = {}
top_slow = R["l_top_slow"][:5]
for i, r in enumerate(top_slow):
    t = pts(r.get("@timestamp"))
    if t:
        J2[f"gap_{i}"] = {"args": (LG, f'filter @requestId = "{r["@requestId"]}" | fields @timestamp, @message '
                                        f'| sort @timestamp asc | limit 300'),
                          "kw": {"start": t - dt.timedelta(seconds=num(r.get("@duration")) / 1000 + 120),
                                 "end": t + dt.timedelta(seconds=60)}}
peaks = sorted(R["l_slow_5m"], key=lambda r: -num(r.get("slow")))[:3]
for i, r in enumerate(peaks):
    t = pts(r.get("t"))
    if t:
        J2[f"peakclients_{i}"] = {"args": (AL, r'parse @message /"ip"\s*:\s*"(?<ip>[^"]+)"/ | parse @message '
                                               r'/"userAgent"\s*:\s*"(?<ua>[^"]*)"/ | stats count() as n by ip, ua '
                                               r'| sort n desc | limit 5'),
                                  "kw": {"start": t, "end": t + dt.timedelta(minutes=5)}}
# pick a 504 sample (prefer path, from the biggest 504 bucket)
s504 = None
samples = [r for r in R["a_504_samples"] if a.path.lower() in (r.get("@message") or "").lower()] or R["a_504_samples"]
if samples:
    big = {pts(r.get("t")) for r in R["a_504_5m"][:5]}
    s504 = next((r for r in samples if (lambda t: t and t.replace(minute=t.minute - t.minute % 5, second=0, microsecond=0) in big)(pts(r["@timestamp"]))), samples[0])
    t = pts(s504["@timestamp"])
    J2["corr_504"] = {"args": (LG, 'filter @type="REPORT" and @duration > 28000 | fields @timestamp, @requestId, @duration, '
                                   '@maxMemoryUsed/1000/1000 as mem_mb | sort @duration desc | limit 5'),
                      "kw": {"start": t - dt.timedelta(seconds=40), "end": t + dt.timedelta(seconds=90)}}
R2 = run(J2)

# silent gap analysis
gaps = []
for i, r in enumerate(top_slow):
    lines = [(pts(x["@timestamp"]), x.get("@message", "")) for x in R2.get(f"gap_{i}", [])]
    lines = [x for x in lines if x[0]]
    best = (0, "", "")
    for (t1, m1), (t2, m2) in zip(lines, lines[1:]):
        g = (t2 - t1).total_seconds()
        if g > best[0]: best = (g, m1, m2)
    gaps.append({"requestId": r["@requestId"], "at_utc": r["@timestamp"], "duration_ms": num(r.get("@duration")),
                 "mem_mb": num(r.get("mem_mb")), "log_lines": len(lines), "max_silent_gap_s": round(best[0], 1),
                 "last_log_before_gap": mask(best[1].strip()[:160]), "next_log": mask(best[2].strip()[:80])})
save("silent_gaps", gaps)

# ---------------- 4. analysis ----------------
print("[4] Analysis")
# traffic bursts
pm = [(pts(r["t"]), num(r["n"])) for r in R["a_per_min"] if pts(r.get("t"))]
first_min = [n for t, n in pm if t.minute % 5 == 0]
other_min = [n for t, n in pm if t.minute % 5 != 0]
burst_first = statistics.mean(first_min) if first_min else None
burst_other = statistics.median(other_min) if other_min else None
burst_other_p75 = statistics.quantiles(other_min, n=4)[2] if len(other_min) > 4 else burst_other

# recurring peaks by time-of-day
tod = defaultdict(list)
for r in R["l_slow_5m"]:
    t = pts(r.get("t"))
    if t: tod[t.strftime("%H:%M")].append((t.date(), num(r["slow"]), num(r["max_ms"])))
peak_rows = sorted([{"utc_time": k, "days": len({d for d, _, _ in v}), "slow_total": sum(s for _, s, _ in v),
                     "slow_range": rng([s for _, s, _ in v]), "max_s_range": rng([m for _, _, m in v], 0, 1000)}
                    for k, v in tod.items()], key=lambda r: -r["slow_total"])
save("recurring_peaks", peak_rows)
main_peak = peak_rows[0] if peak_rows else None
other_peaks = [r["utc_time"] for r in peak_rows[1:6] if r["slow_total"] >= 0.1 * (main_peak or {}).get("slow_total", 1)]

# 504 + correlation
st_tot = {r["st"]: int(num(r["n"])) for r in R["a_status"]}
n504 = st_tot.get("504", 0)
def jparse(m):
    try: return json.loads(m)
    except Exception:
        d = {}
        for k in ("requestId", "ip", "status", "userAgent", "resourcePath", "path", "requestTime", "responseLength"):
            mm_ = re.search(rf'"{k}"\s*:\s*"?([^",}}]+)', m or "")
            if mm_: d[k] = mm_.group(1)
        return d
ev504 = jparse(s504["@message"]) if s504 else {}
corr = (R2.get("corr_504") or [None])[0]

# clients
top_clients = R["a_clients"][:5]
peak_clients = []
for i, r in enumerate(peaks):
    for c in R2.get(f"peakclients_{i}", [])[:3]:
        peak_clients.append({"peak_bucket_utc": r["t"][:16], "ip": c.get("ip"), "userAgent": c.get("ua"), "requests": c.get("n")})
save("peak_clients", peak_clients)
sched_client = peak_clients[0] if peak_clients else (top_clients[0] if top_clients else None)

# misc
lens = [num(r["len"]) for r in R["a_resp_len"] if r.get("len")]
cold = R["l_cold_5m"]
cold_max = max([num(r["cold"]) for r in cold] or [0])
init_avg = statistics.mean([num(r["init_avg"]) for r in cold]) if cold else None
inv_tot = tot["inv"] or num(O.get("inv"))
inv_5m = statistics.median([num(r["n"]) for r in R["l_invalid_5m"]]) if R["l_invalid_5m"] else 0
version = (re.search(r"\[(.+?)\]", (R["l_version"] or [{}])[0].get("@logStream", "")) or [None, LC.get("Version", "$LATEST")])[1]
mem_cfg = LC.get("MemorySize") or num(O.get("mem_mb"))
lam_timeout = LC.get("Timeout")
gb_week = SCANNED[0] / 1e9 / DAYS * 7
dump_per_inv = P["event_dump"] / inv_tot if inv_tot else 0
cred_keys = [k for k in ("SYSTEM_KEY", "SYSTEM_SECRET", "RC_SYSTEM_KEY", "RC_SYSTEM_SECRET") if P[k]]
big_gaps = [g for g in gaps if g["max_silent_gap_s"] >= 10]

# ---------------- 5. RCA text ----------------
print("[5] Writing RCA")
W = f"{START:%b %d}–{END:%b %d, %Y}"
L = []
add = L.append
add("Hi Team,\n")
add(f"We investigated the {FN} API latency and timeout issues reported during {W}, focusing on {a.path}. "
    f"Analysis was performed using API Gateway and Lambda logs in CloudWatch Logs Insights and CloudWatch metrics.\n")
add("## Environment\n")
add(f"- Region: {E['region']}")
add(f"- API: {api_name} ({E['api_id']}), {E['stage']} stage")
add(f"- Lambda: {FN}, version {version}, {fmtn(mem_cfg)} MB, timeout {lam_timeout}s")
add(f"- Log groups: {AL}, {LG}")
add(f"- Window (UTC): {START:%Y-%m-%d %H:%M} → {END:%Y-%m-%d %H:%M}\n")

# Determine an evidence-based cause statement and confidence level.
over29 = int(num((R["l_over29"] or [{}])[0].get("n")))
api_timeout_confirmed = bool(over29 or n504)
downstream_evidence = bool(big_gaps)
burst_evidence = bool(main_peak and burst_first is not None and burst_other is not None and burst_first >= 3 * max(burst_other, 1))
if api_timeout_confirmed and downstream_evidence:
    cause_confidence = "High for timeout mechanism; medium for exact downstream dependency"
    cause_statement = (f"Requests reached or exceeded the API Gateway integration timeout while Lambda continued running. "
                       f"The long silent intervals inside the slowest Lambda invocations indicate waiting on an uninstrumented "
                       f"downstream operation rather than CPU, memory, throttling, or cold-start pressure.")
elif api_timeout_confirmed:
    cause_confidence = "High for timeout mechanism; low for the underlying slow operation"
    cause_statement = ("API Gateway returned 504 because backend execution exceeded the integration timeout. "
                       "Current application logs do not identify which internal or downstream step consumed the time.")
elif downstream_evidence:
    cause_confidence = "Medium"
    cause_statement = ("Long Lambda execution gaps indicate blocking on an uninstrumented downstream operation, but no matching "
                       "API Gateway 504 was available to prove that this produced the reported client failure.")
else:
    cause_confidence = "Low"
    cause_statement = ("The available metrics and logs show symptoms but do not contain enough request-level timing evidence to "
                       "identify a defensible root cause.")

add("## 1. Summary\n")
add(f"- **Incident:** Intermittent latency and errors affected `{a.path}` during {W}.")
add(f"- **Most likely cause:** {cause_statement}")
add(f"- **Confidence:** {cause_confidence}.")
add(f"- **Customer-visible effect:** {fmtn(n504)} confirmed HTTP 504 responses; {fmtn(over29)} Lambda invocations exceeded approximately 29 seconds.")
if burst_evidence:
    add("- **Trigger/amplifier:** Synchronized five-minute client polling created recurring request bursts that increased pressure on the slow downstream path.")
if P["invalid_token"] or P["not_registered"]:
    add(f"- **Separate error stream:** Authentication/registration failures were also present: invalid token {fmtn(P['invalid_token'])}, not registered {fmtn(P['not_registered'])}. These are client/configuration errors and should not be treated as the cause of 504 latency unless correlated by request ID and timestamp.")
add("")
add("## 2. Key Findings\n")
if burst_first is not None:
    ratio = burst_first / max(burst_other or 1, 1)
    add(f"- **Traffic bursts:** Approximately {fmtn(burst_first)} requests arrive during the first minute of every "
        f"5-minute interval, while intervening minutes typically see only {fmtn(burst_other)}–{fmtn(burst_other_p75)} requests."
        + (" This suggests synchronized client polling." if ratio >= 5 else ""))
if main_peak:
    add(f"- **Peak latency:** At {main_peak['utc_time']} UTC ({main_peak['days']} of {DAYS:.0f} days), "
        f"{main_peak['slow_range']} requests take over {SL/1000:.0f} seconds, with maximum durations of "
        f"{main_peak['max_s_range']} seconds."
        + (f" Additional peaks occur around {', '.join(other_peaks)} UTC." if other_peaks else ""))
over29 = int(num((R["l_over29"] or [{}])[0].get("n")))
if over29 or n504:
    add(f"- **API Gateway timeouts:** {fmtn(over29)} Lambda invocations exceeded ~29 seconds and API Gateway returned "
        f"{fmtn(n504)} HTTP 504 responses. Lambda continues executing after the 504 (Lambda timeout {lam_timeout}s).")
if big_gaps:
    add(f"- **Likely downstream bottleneck:** The slowest invocations show no logs for "
        f"{rng([g['max_silent_gap_s'] for g in big_gaps])} seconds after the last log line "
        f"(e.g. \"{big_gaps[0]['last_log_before_gap'][:80]}\"), suggesting a slow downstream call (DB, external host or VEN). "
        f"The current logs cannot identify the exact call.")
ro = []
if P is not None and int(num((R["l_timeouts"] or [{}])[0].get("n"))) == 0: ro.append("no Lambda Task timed out messages")
if O.get("max_mem_mb"): ro.append(f"memory usage remains below {fmtn(num(O['max_mem_mb']) + 1)} MB of {fmtn(mem_cfg)} MB")
if err_per_hour: ro.append(f"errors remain relatively steady at approximately {fmtn(statistics.mean(err_per_hour))}/hour "
                           f"(max {fmtn(max(err_per_hour))}/hour)")
if tot["thr"] == 0: ro.append("no Lambda throttling")
if ro: add(f"- **Ruled out:** {'; '.join(ro)}.")
add("")

add("## 3. Representative Log Evidence\n")
if ev504:
    add(f"On {pts(s504['@timestamp']):%b %d at %H:%M} UTC, API Gateway returned HTTP 504 for "
        f"{ev504.get('resourcePath') or ev504.get('path') or a.path}:\n")
    add(f"    Request ID: {ev504.get('requestId', 'n/a')}\n    Client IP: {ev504.get('ip', 'n/a')}\n"
        f"    HTTP status: {ev504.get('status', '504')}\n")
if corr:
    add("The corresponding Lambda invocation (matched by time window) showed:\n")
    add(f"    Lambda Request ID: {corr['@requestId']}\n    Duration: {fmtn(num(corr['@duration']), 2)} ms\n"
        f"    Max Memory Used: {fmtn(num(corr['mem_mb']))} MB / {fmtn(mem_cfg)} MB\n")
    g = next((x for x in gaps if x["requestId"] == corr["@requestId"]), None) or (big_gaps[0] if big_gaps else None)
    add(f"The invocation ran ~{num(corr['@duration'])/1000:.1f} seconds"
        + (f" with a {g['max_silent_gap_s']} s gap without log entries after \"{g['last_log_before_gap'][:60]}\"" if g else "")
        + ", while the client had already received a 504 at around 29 seconds."
        + (f" Similar long invocations recur at {main_peak['utc_time']} UTC on {main_peak['days']} days." if main_peak else ""))
elif not ev504:
    add("No HTTP 504 entries were found in the access log for this window.")
near29 = int(num((R["l_near29"] or [{}])[0].get("n")))
if near29:
    add(f"\nAdditionally, {fmtn(near29)} invocations finished between 29.0 and 30.5 seconds, potentially indicating a "
        f"downstream client or service timeout of approximately 29–30 seconds.")
add("")

add("## 4. Traffic and Error Observations\n")
if cold: add(f"- **Cold starts:** Up to {fmtn(cold_max)} per 5-minute burst, with approximately {fmtn(init_avg)} ms initialization time.")
add(f"- **Errors:** Approximately {fmtn(tot['err'])} errors out of {fmtn(inv_tot)} invocations "
    f"({100*tot['err']/inv_tot if inv_tot else 0:.2f}%), averaging around "
    f"{fmtn(statistics.mean(err_per_hour) if err_per_hour else 0)}/hour.")
if P["something_wrong"]:
    add(f"- **500 errors:** {fmtn(P['something_wrong'])} 'Something went wrong' responses. "
        + ("The original exception is not logged; only the generic response" + (" and runtime stack trace appear." if P["stack_trace"] else " appears.")))
if P["invalid_token"] or P["not_registered"]:
    add(f"- **400 errors:** Invalid token ({fmtn(P['invalid_token'])}) and Not registered as demand response partner "
        f"({fmtn(P['not_registered'])}) errors occur."
        + (f" ~{fmtn(inv_5m)} invalid-token errors every five minutes suggest a client polling with an expired token." if inv_5m >= 1 else ""))
if P["status_str"] and P["status_num"]:
    add(f"- **statusCode format inconsistent:** {fmtn(P['status_str'])} string values (\"'400'\") vs {fmtn(P['status_num'])} "
        f"numeric (400), which may affect API Gateway error mapping. Expected 4xx responses thrown as Lambda errors inflate the Errors metric.")
if lens:
    add(f"- **Response sizes:** {a.path} responses vary from approximately {min(lens)/1024:,.0f} KB to {max(lens)/1024:,.0f} KB.")
if sched_client:
    add(f"- **Clients:** Recurring peaks appear to originate from scheduled clients, e.g. {sched_client.get('ip')} "
        f"using {sched_client.get('userAgent') or sched_client.get('ua') or 'unknown UA'}.")
if st_tot:
    add(f"- **HTTP status totals:** " + ", ".join(f"{k}: {fmtn(v)}" for k, v in sorted(st_tot.items())))
add("")

add("## 5. Lambda Error Patterns and Samples\n")
pattern_labels = {
    "something_wrong": "Generic server-side failure ('Something went wrong')",
    "invalid_token": "Invalid/expired token",
    "not_registered": "Caller not registered as demand-response partner",
    "stack_trace": "Stack trace / runtime exception",
    "status_str": "statusCode emitted as string",
    "status_num": "statusCode emitted as number",
}
shown = False
for key in ("something_wrong", "invalid_token", "not_registered", "stack_trace", "status_str", "status_num"):
    if P.get(key):
        shown = True
        add(f"- **{pattern_labels[key]}:** {fmtn(P[key])} matching log entries.")
if not shown:
    add("- No configured Lambda error patterns were found in the selected window.")
samples500 = R.get("l_500_sample") or []
if samples500:
    add("\nRepresentative masked samples:")
    for row in samples500[:5]:
        msg = mask((row.get("@message") or "").replace("\n", " ").strip())[:500]
        add(f"    {row.get('@timestamp', 'n/a')} | requestId={row.get('@requestId', 'n/a')} | {msg}")
if P["something_wrong"] and not P["stack_trace"]:
    add("- **Evidence gap:** The function logs the generic response but not the originating exception, so the precise code path cannot be proven from CloudWatch logs.")
add("")
add("## 6. Recommended Corrective Actions\n")
add(f"- **Investigate downstream latency:** Identify the calls made by {a.path} and other affected controllers "
    "(DB, HOST, VEN, S3, etc.) and why they slow down during synchronized bursts. Check connection pools, rate limits, locks and capacity.")
if near29: add("- **Check downstream timeouts:** Verify whether any client or service has a timeout near 29–30 seconds.")
if main_peak:
    add(f"- **Identify scheduled clients:** Investigate callers behind the {', '.join([main_peak['utc_time']] + other_peaks)} "
        "UTC peaks; consider staggering polling schedules.")
add("- **Improve tracing:** Add per-step timing logs (e.g. dbQuery: 1234 ms) and enable AWS X-Ray.")
if P["something_wrong"]: add("- **Improve exception logging:** Capture the original exception before returning the generic 500 response.")
if P["invalid_token"] or P["status_str"]:
    add("- **Correct error handling:** Return proper 4xx responses instead of throwing expected client errors; standardize statusCode.")
if lam_timeout and lam_timeout > 29:
    add(f"- **Align timeouts:** Lambda timeout ({lam_timeout}s) exceeds the 29s API Gateway limit; reduce it or fail fast downstream.")
add("")

if P["bearer"] or cred_keys:
    add("## 7. Security Concern — Credential Exposure\n")
    what = ([f"the caller's Bearer token ({fmtn(P['bearer'])} log lines)"] if P["bearer"] else []) + \
           ([f"stage-variable credentials ({', '.join(cred_keys)})"] if cred_keys else [])
    add(f"- The Lambda logs the full request event"
        + (f" ~{dump_per_inv:.1f} times per invocation" if dump_per_inv >= 1.5 else "")
        + f", including {' and '.join(what)} in plain text in {LG}.")
    add("- Stop logging sensitive values; mask credentials and log only required fields.")
    add("- Security team review is requested to determine whether credential rotation is necessary.")
    add(f"- Event logging also increases log volume: ~{gb_week:,.1f} GB scanned per week by these queries.\n")

add("**RCA conclusion:** " + cause_statement +
    (" Synchronized polling is a likely load amplifier, not by itself proof of the failing dependency." if burst_evidence else "") +
    (" Credential exposure in logs is a separate urgent security issue." if (P["bearer"] or cred_keys) else ""))
RCA = "\n".join(L)
with open(f"{OUT}/RCA.md", "w", encoding="utf-8") as f:
    f.write(RCA)

# ---------------- 6. HTML ----------------
esc = lambda x: html.escape(str(x if x is not None else ""))
def md2html(md):
    o, inlist, pre = [], False, []
    for line in md.split("\n"):
        if line.startswith("    "):
            pre.append(esc(line.strip())); continue
        if pre: o.append("<pre>" + "\n".join(pre) + "</pre>"); pre = []
        b = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", esc(line))
        if line.startswith("- "):
            if not inlist: o.append("<ul>"); inlist = True
            o.append(f"<li>{b[2:]}</li>"); continue
        if inlist: o.append("</ul>"); inlist = False
        if line.startswith("## "): o.append(f"<h3>{b[3:]}</h3>")
        elif line.strip(): o.append(f"<p>{b}</p>")
    if pre: o.append("<pre>" + "\n".join(pre) + "</pre>")
    if inlist: o.append("</ul>")
    return "\n".join(o)

def table(rows, cols=None, limit=100):
    if not rows: return "<p class='m'>No rows</p>"
    cols = cols or list(rows[0].keys())
    return ("<div class='tw'><table><tr>" + "".join(f"<th>{esc(c)}</th>" for c in cols) + "</tr>" +
            "".join("<tr>" + "".join(f"<td>{esc(mask(str(r.get(c, ''))))}</td>" for c in cols) + "</tr>" for r in rows[:limit]) +
            "</table></div>")

appendix = [
    ("Recurring slow peaks (time of day, UTC)", peak_rows[:15]),
    ("Slowest invocations + silent gap", gaps),
    ("Top 5-min buckets with slow requests", R["l_slow_5m"][:20]),
    ("HTTP 504 by 5-min bucket", R["a_504_5m"][:20]),
    ("Top clients in peak buckets", peak_clients),
    ("Top clients overall", top_clients),
    ("Cold starts per 5-min bucket", cold[:10]),
    ("Log pattern counts", [{"pattern": k, "count": v} for k, v in P.items()]),
    ("HTTP status totals", [{"status": k, "count": v} for k, v in sorted(st_tot.items())]),
]
report = f"""<!doctype html><html><head><meta charset="utf-8"><title>RCA {esc(FN)} {esc(a.path)}</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;max-width:1100px;margin:24px auto;color:#222;line-height:1.45}}
h3{{color:#632ca6;border-bottom:2px solid #632ca6;padding-bottom:3px}} h2{{margin-top:40px}}
pre{{background:#f6f6f6;border:1px solid #ddd;padding:8px}} .m{{color:#888}}
table{{border-collapse:collapse;width:100%;font-size:12px}} th,td{{border:1px solid #ddd;padding:4px 6px;text-align:left;vertical-align:top}}
th{{background:#f1ecf8}} td{{font-family:Consolas,monospace;word-break:break-word}} .tw{{max-height:420px;overflow:auto}}
#rca{{background:#fff;border:1px solid #ccc;padding:16px 24px;border-radius:6px}} button{{padding:6px 14px;margin:8px 0}}</style></head><body>
<h1>RCA – {esc(FN)} {esc(a.path)} ({esc(a.env)})</h1>
<p class="m">Generated {dt.datetime.now():%Y-%m-%d %H:%M} · window UTC {START:%Y-%m-%d %H:%M} → {END:%Y-%m-%d %H:%M} ·
script runtime {time.time()-T0:.0f}s · secrets masked</p>
<button onclick="navigator.clipboard.write([new ClipboardItem({{'text/html':new Blob([document.getElementById('rca').innerHTML],{{type:'text/html'}})}})]).then(()=>alert('Copied'))">Copy RCA</button>
<div id="rca">{md2html(RCA)}</div>
<h2>Appendix – supporting data</h2>
{"".join(f"<h3>{esc(t)}</h3>{table(rows)}" for t, rows in appendix)}
</body></html>"""
rp = os.path.abspath(f"{OUT}/report.html")
with open(rp, "w", encoding="utf-8") as f:
    f.write(report)
print(f"\n{RCA}\n\nDone in {time.time()-T0:.0f}s -> {rp}")
if not a.no_open:
    webbrowser.open("file://" + rp)