#!/usr/bin/env python3
"""Find newly started AWS ECS and Datadog containers, then correlate them.

AWS source: ECS tasks/containers in selected regions.
Datadog source: GET /api/v2/containers, filtered by started_at.
Correlation: full/short container ID, ECS task ARN, container name, and host metadata.
"""
import argparse, os, sys, json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

try:
    import boto3
    import requests
except ImportError:
    print("ERROR: Run: pip install boto3 requests")
    sys.exit(1)
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError, ProfileNotFound

FMT = "%Y-%m-%d %H:%M:%S"
MAXW = 28


def load_env(path):
    p=Path(path)
    if not p.exists(): return
    for line in p.read_text(encoding="utf-8").splitlines():
        line=line.strip()
        if line and not line.startswith("#") and "=" in line:
            k,v=line.split("=",1); os.environ.setdefault(k.strip(),v.strip().strip('"').strip("'"))


def cli():
    p=argparse.ArgumentParser(description="Find and map newly started AWS ECS and Datadog containers")
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--last-hours",type=float,metavar="HOURS")
    g.add_argument("--from",dest="date_from",metavar="DATETIME",help='YYYY-MM-DD HH:MM:SS')
    p.add_argument("--to",dest="date_to",metavar="DATETIME",help='YYYY-MM-DD HH:MM:SS')
    p.add_argument("--timezone",default="Asia/Kolkata")
    p.add_argument("--regions",nargs="+",default=["us-east-1","us-east-2"])
    p.add_argument("--profile",help="AWS CLI profile")
    p.add_argument("--dd-filter",default="",help='Datadog container tags, e.g. env:production')
    p.add_argument("--site",help="Datadog site")
    p.add_argument("--env-file",default=".env")
    p.add_argument("--include-stopped",action="store_true",help="Also request recently stopped ECS tasks")
    p.add_argument("--aws-only",action="store_true")
    p.add_argument("--datadog-only",action="store_true")
    p.add_argument("--debug",action="store_true")
    a=p.parse_args()
    if a.date_from and not a.date_to:p.error("--to is required with --from")
    if a.date_to and not a.date_from:p.error("--from is required with --to")
    if a.last_hours is not None and a.last_hours<=0:p.error("--last-hours must be > 0")
    if a.aws_only and a.datadog_only:p.error("Use only one of --aws-only or --datadog-only")
    return a


def time_range(a):
    try:tz=ZoneInfo(a.timezone)
    except ZoneInfoNotFoundError:raise ValueError(f"Invalid timezone: {a.timezone}")
    now=datetime.now(timezone.utc)
    if a.last_hours is not None:return now-timedelta(hours=a.last_hours),now,tz,f"Last {a.last_hours:g} hour(s)"
    try:
        start=datetime.strptime(a.date_from,FMT).replace(tzinfo=tz).astimezone(timezone.utc)
        end=datetime.strptime(a.date_to,FMT).replace(tzinfo=tz).astimezone(timezone.utc)
    except ValueError as e:raise ValueError('Use date format "YYYY-MM-DD HH:MM:SS"') from e
    if start>end:raise ValueError("--from cannot be after --to")
    return start,end,tz,f"{a.date_from} to {a.date_to} ({a.timezone})"


def chunks(items,n):
    for i in range(0,len(items),n):yield items[i:i+n]


def arn_name(value):return str(value or "").rsplit("/",1)[-1]


def aws_session(profile):return boto3.Session(profile_name=profile) if profile else boto3.Session()


def task_service(task):
    group=str(task.get("group") or "")
    return group.split(":",1)[1] if group.startswith("service:") else group or "N/A"


def aws_ecs_containers(session,regions,start,end,include_stopped,debug=False):
    records=[]; region_counts={}
    for region in regions:
        ecs=session.client("ecs",region_name=region); region_total=0
        clusters=[]
        for page in ecs.get_paginator("list_clusters").paginate():clusters.extend(page.get("clusterArns",[]))
        if debug:print(f"DEBUG AWS {region}: {len(clusters)} ECS cluster(s)")
        for cluster_arn in clusters:
            statuses=["RUNNING"] + (["STOPPED"] if include_stopped else [])
            task_arns=[]
            for status in statuses:
                for page in ecs.get_paginator("list_tasks").paginate(cluster=cluster_arn,desiredStatus=status):
                    task_arns.extend(page.get("taskArns",[]))
            for batch in chunks(sorted(set(task_arns)),100):
                if not batch:continue
                tasks=ecs.describe_tasks(cluster=cluster_arn,tasks=batch,include=["TAGS"]).get("tasks",[])
                for task in tasks:
                    started=task.get("startedAt") or task.get("createdAt")
                    if not started or not(start<=started<=end):continue
                    stopped=task.get("stoppedAt"); launch=task.get("launchType") or task.get("capacityProviderName") or "N/A"
                    task_id=arn_name(task.get("taskArn")); task_def=arn_name(task.get("taskDefinitionArn")); service=task_service(task)
                    az=task.get("availabilityZone") or "N/A"; eni={}
                    for attachment in task.get("attachments",[]):
                        for detail in attachment.get("details",[]):eni[detail.get("name")]=detail.get("value")
                    for c in task.get("containers",[]):
                        cid=c.get("runtimeId") or "N/A"; name=c.get("name") or "N/A"
                        records.append({"source":"AWS","region":region,"cluster":arn_name(cluster_arn),"service":service,
                          "task":task_id,"task_definition":task_def,"container":name,"container_id":cid,"image":c.get("image") or "N/A",
                          "image_digest":c.get("imageDigest") or "N/A","status":c.get("lastStatus") or task.get("lastStatus") or "N/A",
                          "health":c.get("healthStatus") or task.get("healthStatus") or "N/A","started":started,"stopped":stopped,
                          "launch_type":launch,"az":az,"private_ip":eni.get("privateIPv4Address","N/A"),
                          "host":eni.get("privateDnsName","N/A"),"cpu":task.get("cpu") or "N/A","memory":task.get("memory") or "N/A"})
                        region_total+=1
        region_counts[region]=region_total
    return records,region_counts


def dd_base(site):
    site=site.replace("https://","").replace("http://","").rstrip("/")
    return "https://api.datadoghq.com" if site=="datadoghq.com" else f"https://api.{site}"


def dd_get(url,headers,params):
    r=requests.get(url,headers=headers,params=params,timeout=90)
    if r.status_code==403:raise RuntimeError("Datadog 403: verify keys, container monitoring access, app-key scope, and DD_SITE")
    if r.status_code==429:raise RuntimeError(f"Datadog 429 rate limit; Retry-After={r.headers.get('Retry-After','unknown')}")
    r.raise_for_status();return r.json()


def first(d,*keys,default="N/A"):
    for key in keys:
        value=d.get(key)
        if value not in (None,"",[]):return value
    return default


def parse_dd_time(value):
    if value in (None,"","N/A"):return None
    if isinstance(value,(int,float)):
        if value>10**12:value/=1000
        return datetime.fromtimestamp(value,timezone.utc)
    try:return datetime.fromisoformat(str(value).replace("Z","+00:00")).astimezone(timezone.utc)
    except ValueError:return None


def dd_tags(attrs):
    t=attrs.get("tags") or []
    if isinstance(t,dict):return [f"{k}:{v}" for k,v in t.items()]
    return [str(x) for x in t]


def tv(tags,names):
    names={x.lower() for x in names}
    for tag in tags:
        if ":" in tag:
            k,v=tag.split(":",1)
            if k.lower() in names and v:return v
    return "N/A"


def datadog_containers(api,app,site,start,end,tag_filter,debug=False):
    headers={"DD-API-KEY":api,"DD-APPLICATION-KEY":app,"Accept":"application/json"};url=dd_base(site)+"/api/v2/containers"
    cursor=None;records=[];pages=0
    while True:
        params={"page[size]":1000,"sort":"started_at"}
        if tag_filter:params["filter[tags]"]=tag_filter
        if cursor:params["page[cursor]"]=cursor
        data=dd_get(url,headers,params);pages+=1
        for item in data.get("data") or []:
            a=item.get("attributes") or {}; tags=dd_tags(a)
            started=parse_dd_time(first(a,"started_at","startedAt",default=None))
            if not started or not(start<=started<=end):continue
            cid=str(item.get("id") or first(a,"container_id","containerId"));
            records.append({"source":"Datadog","region":tv(tags,["region","aws_region"]),
              "cluster":tv(tags,["ecs_cluster_name","kube_cluster_name","cluster_name"]),
              "service":tv(tags,["service","ecs_service"]),"task":tv(tags,["task_arn","ecs_task_arn","task_id"]),
              "task_definition":tv(tags,["task_definition","task_family"]),
              "container":first(a,"name","container_name",default=tv(tags,["container_name","short_image"])),
              "container_id":cid,"image":first(a,"image_name","image",default=tv(tags,["image_name","image"])),
              "image_digest":first(a,"image_digest",default="N/A"),"status":first(a,"state","status",default="N/A"),
              "health":first(a,"health","health_status",default="N/A"),"started":started,
              "stopped":parse_dd_time(first(a,"finished_at","stopped_at",default=None)),
              "launch_type":tv(tags,["launch_type","ecs_launch_type"]),"az":tv(tags,["availability-zone","availability_zone"]),
              "private_ip":first(a,"network_ips","network_ip",default="N/A"),
              "host":first(a,"host","hostname",default=tv(tags,["host"])),"cpu":first(a,"cpu_limit",default="N/A"),
              "memory":first(a,"memory_limit",default="N/A")})
        cursor=((data.get("meta") or {}).get("pagination") or {}).get("next_cursor")
        if not cursor:break
    if debug:print(f"DEBUG Datadog container pages: {pages}")
    return records


def norm_id(value):return str(value or "").replace("docker://","").lower()


def correlate(aws_rows,dd_rows):
    dd_by_id={}
    for d in dd_rows:
        key=norm_id(d["container_id"])
        if key!="n/a":dd_by_id[key]=d
    output=[];matched=set()
    for a in aws_rows:
        key=norm_id(a["container_id"]);match=dd_by_id.get(key)
        if not match and len(key)>=12:
            match=next((d for k,d in dd_by_id.items() if k.startswith(key) or key.startswith(k)),None)
        output.append((a,match))
        if match:matched.add(id(match))
    unmatched=[d for d in dd_rows if id(d) not in matched]
    return output,unmatched


def short(v):
    if isinstance(v,list):v=",".join(map(str,v))
    s="N/A" if v in (None,"") else str(v);return s if len(s)<=MAXW else s[:MAXW-3]+"..."


def table(headers,rows):
    if not rows:print("No records found.");return
    rows=[[short(x) for x in r] for r in rows];w=[min(max([len(headers[i])]+[len(r[i]) for r in rows]),MAXW) for i in range(len(headers))]
    bar="+-"+"-+-".join("-"*x for x in w)+"-+";print(bar);print("| "+" | ".join(headers[i].ljust(w[i]) for i in range(len(w)))+" |");print(bar)
    for r in rows:print("| "+" | ".join(r[i].ljust(w[i]) for i in range(len(w)))+" |")
    print(bar)


def dt(v):return v.strftime(FMT) if isinstance(v,datetime) else "N/A"


def main():
    a=cli()
    try:
        load_env(a.env_file);start,end,tz,desc=time_range(a)
        print("="*120);print("NEW AWS AND DATADOG CONTAINERS");print("="*120)
        print(f"Range: {desc}\nFrom: {start.astimezone(tz).strftime(FMT+' %Z')} ({dt(start)} UTC)\nTo  : {end.astimezone(tz).strftime(FMT+' %Z')} ({dt(end)} UTC)")
        aws_rows=[];counts={}
        if not a.datadog_only:
            session=aws_session(a.profile); ident=session.client("sts").get_caller_identity();print(f"AWS account: {ident.get('Account')} | Regions: {', '.join(a.regions)}")
            aws_rows,counts=aws_ecs_containers(session,a.regions,start,end,a.include_stopped,a.debug)
            for region in a.regions:print(f"AWS {region}: Found {counts.get(region,0)} newly started ECS container(s).")
        dd_rows=[]
        if not a.aws_only:
            api=os.getenv("DD_API_KEY","").strip();app=os.getenv("DD_APP_KEY","").strip();site=(a.site or os.getenv("DD_SITE") or "datadoghq.com").strip()
            if not api or not app:raise ValueError("DD_API_KEY and DD_APP_KEY are required in environment or .env")
            dd_rows=datadog_containers(api,app,site,start,end,a.dd_filter,a.debug);print(f"Datadog: Found {len(dd_rows)} newly started container(s).")
        pairs,dd_unmatched=correlate(aws_rows,dd_rows)
        print(f"\nTOTAL AWS: {len(aws_rows)} | DATADOG: {len(dd_rows)} | MATCHED: {sum(1 for _,d in pairs if d)}")
        print("\n1. AWS ECS CONTAINER SUMMARY")
        table(["#","Region","Cluster","Service","Task","Container","Container ID","Image","Status","Started UTC","Launch Type"],
              [[i,r["region"],r["cluster"],r["service"],r["task"],r["container"],r["container_id"],r["image"],r["status"],dt(r["started"]),r["launch_type"]] for i,r in enumerate(aws_rows,1)])
        print("\n2. DATADOG CONTAINER SUMMARY")
        table(["#","Region","Cluster","Service","Host","Container","Container ID","Image","Status","Started UTC"],
              [[i,r["region"],r["cluster"],r["service"],r["host"],r["container"],r["container_id"],r["image"],r["status"],dt(r["started"])] for i,r in enumerate(dd_rows,1)])
        print("\n3. AWS TO DATADOG CORRELATION")
        table(["AWS Container ID","AWS Cluster","AWS Service","AWS Container","Datadog Found","DD Host","DD Container","Start Difference"],
              [[x["container_id"],x["cluster"],x["service"],x["container"],"YES" if d else "NO",d["host"] if d else "N/A",d["container"] if d else "N/A",
                f"{abs(int((x['started']-d['started']).total_seconds()))}s" if d else "N/A"] for x,d in pairs])
        print("\n4. DATADOG-ONLY CONTAINERS")
        table(["Container ID","Container","Cluster","Service","Host","Image","Started UTC"],
              [[r["container_id"],r["container"],r["cluster"],r["service"],r["host"],r["image"],dt(r["started"])] for r in dd_unmatched])
        print("\nNOTE: AWS section covers ECS tasks/containers. EKS containers are Kubernetes pods and are expected in Datadog,")
        print("but authoritative AWS-side EKS container enumeration requires Kubernetes API/kubeconfig access.")
    except (ValueError,RuntimeError,OSError,requests.RequestException,BotoCoreError,ClientError,NoCredentialsError,ProfileNotFound) as e:
        print(f"ERROR: {e}");sys.exit(1)

if __name__=="__main__":main()
