#!/usr/bin/env python3
"""Correlate historical AWS EC2 launches with Datadog hosts, uptime, and Events API alerts."""
import argparse, html, json, os, re, sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo
import boto3, requests

FMT="%Y-%m-%d %H:%M:%S"; W=70

def load_env(p):
    p=Path(p)
    if p.exists():
        for s in p.read_text(encoding="utf-8").splitlines():
            s=s.strip()
            if s and not s.startswith("#") and "=" in s:
                k,v=s.split("=",1);os.environ.setdefault(k.strip(),v.strip().strip('"').strip("'"))

def cli():
    p=argparse.ArgumentParser(description="AWS + Datadog host correlation with Events API evidence")
    g=p.add_mutually_exclusive_group(required=True);g.add_argument("--last-hours",type=float);g.add_argument("--from",dest="date_from")
    p.add_argument("--to",dest="date_to");p.add_argument("--timezone",default="Asia/Kolkata");p.add_argument("--regions",nargs="+",default=["us-east-1","us-east-2"])
    p.add_argument("--profile");p.add_argument("--site");p.add_argument("--env-file",default=".env");p.add_argument("--dd-filter",default="*")
    p.add_argument("--event-query",default="source:monitor OR source:system",help="Additional Datadog event query")
    p.add_argument("--monitor-id",help="Optional Datadog monitor ID");p.add_argument("--output",default="new_hosts_events_report.html")
    p.add_argument("--boot-tolerance-minutes",type=int,default=20)
    p.add_argument("--include-stopped-containers",action="store_true",help="Include recently stopped ECS tasks")
    p.add_argument("--containers-only",action="store_true",help="Collect containers without host correlation sections")
    p.add_argument("--debug",action="store_true")
    a=p.parse_args()
    if a.date_from and not a.date_to:p.error("--to required")
    return a

def rng(a):
    tz=ZoneInfo(a.timezone);now=datetime.now(timezone.utc)
    if a.last_hours is not None:return now-timedelta(hours=a.last_hours),now,tz,f"Last {a.last_hours:g} hours"
    x=datetime.strptime(a.date_from,FMT).replace(tzinfo=tz).astimezone(timezone.utc);y=datetime.strptime(a.date_to,FMT).replace(tzinfo=tz).astimezone(timezone.utc)
    if x>y:raise ValueError("--from cannot be after --to")
    return x,y,tz,f"{a.date_from} to {a.date_to} ({a.timezone})"

def ct_tags(d):
    out={};req=d.get("requestParameters") or {};spec=req.get("tagSpecificationSet") or {};spec=spec.get("items",[]) if isinstance(spec,dict) else spec
    for z in spec or []:
        ts=z.get("tags") or z.get("tagSet") or {};ts=ts.get("items",[]) if isinstance(ts,dict) else ts
        for t in ts or []:out[str(t.get("key","")).lower()]=str(t.get("value", ""))
    return out
def val(d,*keys):
    for k in keys:
        if d.get(k.lower()):return d[k.lower()]
    return "N/A"
def normalize_aws_datetime(value, fallback=None):
    """Convert AWS datetime, ISO string, or Unix seconds/milliseconds to UTC datetime."""
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        epoch=float(value)
        if epoch > 100000000000:
            epoch /= 1000.0
        return datetime.fromtimestamp(epoch, timezone.utc)
    if isinstance(value, str) and value.strip():
        text=value.strip()
        try:
            epoch=float(text)
            if epoch > 100000000000:
                epoch /= 1000.0
            return datetime.fromtimestamp(epoch, timezone.utc)
        except ValueError:
            try:
                parsed=datetime.fromisoformat(text.replace("Z", "+00:00"))
                return parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
            except ValueError:
                pass
    return normalize_aws_datetime(fallback) if fallback is not None and fallback is not value else None

def aws_launches(session,regions,start,end,debug):
    rows=[]
    for region in regions:
        ct=session.client("cloudtrail",region_name=region);found=[]
        pages=ct.get_paginator("lookup_events").paginate(LookupAttributes=[{"AttributeKey":"EventName","AttributeValue":"RunInstances"}],StartTime=start,EndTime=end)
        for page in pages:
            for e in page.get("Events",[]):
                d=json.loads(e.get("CloudTrailEvent") or "{}");tags=ct_tags(d);items=(((d.get("responseElements") or {}).get("instancesSet") or {}).get("items") or [])
                ident=d.get("userIdentity") or {}
                issuer=((ident.get("sessionContext") or {}).get("sessionIssuer") or {})
                identity_type=ident.get("type") or "N/A"
                full_arn=ident.get("arn") or issuer.get("arn") or "N/A"
                principal_id=ident.get("principalId") or "N/A"
                session_name="N/A"
                if full_arn != "N/A" and ":assumed-role/" in full_arn:
                    arn_tail=full_arn.split(":assumed-role/",1)[1]
                    arn_parts=arn_tail.split("/",1)
                    role_name=arn_parts[0] or "N/A"
                    session_name=arn_parts[1] if len(arn_parts)>1 else "N/A"
                else:
                    role_name=issuer.get("userName") or "N/A"
                creator_name=(ident.get("userName") or issuer.get("userName") or
                              session_name if session_name != "N/A" else full_arn)
                if creator_name in (None, ""):
                    creator_name="N/A"
                for i in items:
                    iid=i.get("instanceId")
                    launch=normalize_aws_datetime(i.get("launchTime"), e.get("EventTime"))
                    found.append({"id":iid,"host":val(tags,"name") if val(tags,"name")!="N/A" else iid,"type":i.get("instanceType","N/A"),"region":region,
                      "az":(i.get("placement") or {}).get("availabilityZone","N/A"),"launch":launch,"env":val(tags,"env","environment"),"project":val(tags,"service","project","application"),
                      "asg":val(tags,"aws:autoscaling:groupname"),"private_ip":i.get("privateIpAddress","N/A"),"private_dns":i.get("privateDnsName","N/A"),
                      "creator":creator_name,"creator_type":identity_type,"creator_role":role_name,
                      "creator_session":session_name,"creator_arn":full_arn,"principal_id":principal_id})
        inv={};ec2=session.client("ec2",region_name=region)
        for p in ec2.get_paginator("describe_instances").paginate():
            for r in p.get("Reservations",[]):
                for i in r.get("Instances",[]):inv[i.get("InstanceId")]=i
        for x in found:
            i=inv.get(x["id"])
            if i:
                t={str(z.get("Key","")).lower():str(z.get("Value","")) for z in i.get("Tags",[])}
                x.update({"host":val(t,"name") if val(t,"name")!="N/A" else x["host"],"type":i.get("InstanceType",x["type"]),"state":i.get("State",{}).get("Name","N/A"),
                          "private_ip":i.get("PrivateIpAddress",x["private_ip"]),"private_dns":i.get("PrivateDnsName",x["private_dns"]),"evidence":"CloudTrail + EC2"})
            else:x.update({"state":"terminated/not-in-inventory","evidence":"CloudTrail RunInstances"})
        if debug:print(f"DEBUG AWS {region}: {len(found)} launches")
        rows.extend(found)
    return sorted({x["id"]:x for x in rows}.values(),key=lambda x:x["launch"],reverse=True)

def base(site):
    site=site.replace("https://","").rstrip("/");return "https://api.datadoghq.com" if site=="datadoghq.com" else f"https://api.{site}"
def req(method,url,h,**kw):
    r=requests.request(method,url,headers=h,timeout=90,**kw)
    if r.status_code==403:raise RuntimeError(f"Datadog 403 for {url}: verify events_read/timeseries_query permissions")
    r.raise_for_status();return r.json()
def event_text(item):
    a=item.get("attributes") or {};parts=[a.get("title"),a.get("message"),a.get("text"),json.dumps(a.get("attributes") or {})," ".join(a.get("tags") or [])]
    return " ".join(str(x) for x in parts if x)
def event_fields(item):
    a=item.get("attributes") or {};attrs=a.get("attributes") or {};tags=a.get("tags") or []
    monitor=attrs.get("monitor",{}).get("id") if isinstance(attrs.get("monitor"),dict) else attrs.get("monitor_id")
    if not monitor:
        m=re.search(r"(?:@monitor\.id:|monitor[_ .-]?id[:= ]+)(\d+)",event_text(item),re.I);monitor=m.group(1) if m else "N/A"
    ts=a.get("timestamp") or a.get("date_happened")
    if isinstance(ts,(int,float)):ts=datetime.fromtimestamp(ts/1000 if ts>1e12 else ts,timezone.utc)
    elif isinstance(ts,str):
        try:ts=datetime.fromisoformat(ts.replace("Z","+00:00"))
        except ValueError:ts=None
    return {"event_id":item.get("id","N/A"),"title":a.get("title") or attrs.get("title") or "N/A","monitor_id":str(monitor or "N/A"),"time":ts,"text":event_text(item)}
def dd_events(api,app,site,start,end,query,monitor,debug):
    h={"DD-API-KEY":api,"DD-APPLICATION-KEY":app,"Content-Type":"application/json","Accept":"application/json"};url=base(site)+"/api/v2/events/search"
    q=f"({query})" if query else "*"
    if monitor:q=f"({q}) AND @monitor.id:{monitor}"
    cursor=None;out=[]
    while True:
        body={"filter":{"from":str(int(start.timestamp()*1000)),"to":str(int(end.timestamp()*1000)),"query":q},"sort":"timestamp","page":{"limit":1000}}
        if cursor:body["page"]["cursor"]=cursor
        d=req("POST",url,h,json=body);out += [event_fields(x) for x in d.get("data") or []]
        cursor=((d.get("meta") or {}).get("page") or {}).get("after") or ((d.get("meta") or {}).get("pagination") or {}).get("next_cursor")
        if not cursor:break
    if debug:print(f"DEBUG Datadog Events query={q!r}: {len(out)} events")
    return out

def dd_uptime(api,app,site,start,end,flt,tol,debug):
    h={"DD-API-KEY":api,"DD-APPLICATION-KEY":app};q=f"avg:system.uptime{{{flt}}} by {{host}}";d=req("GET",base(site)+"/api/v1/query",h,params={"from":int((start-timedelta(minutes=15)).timestamp()),"to":int(end.timestamp()),"query":q});out=[]
    for s in d.get("series") or []:
        host=next((str(t).split(":",1)[1] for t in s.get("tag_set") or [] if str(t).startswith("host:")),"");pts=[(float(p[0])/1000,float(p[1])) for p in s.get("pointlist") or [] if p[1] is not None]
        if host and pts:
            ep,up=min(pts);boot=datetime.fromtimestamp(ep,timezone.utc)-timedelta(seconds=up)
            if start-tol<=boot<=end+tol:out.append({"host":host,"boot":boot})
    if debug:print(f"DEBUG Datadog uptime matches: {len(out)}")
    return out

def chunks(values, size):
    for index in range(0, len(values), size):
        yield values[index:index + size]


def arn_name(value):
    return str(value or "N/A").rsplit("/", 1)[-1]


def aws_ecs_containers(session, regions, start, end, include_stopped, debug=False):
    """Collect ECS containers whose task start time falls in the selected range."""
    records=[]
    region_counts={}
    warnings=[]
    for region in regions:
        client=session.client("ecs", region_name=region)
        region_records=[]
        try:
            cluster_arns=[]
            for page in client.get_paginator("list_clusters").paginate():
                cluster_arns.extend(page.get("clusterArns", []))
            for cluster_arn in cluster_arns:
                task_arns=[]
                statuses=["RUNNING"] + (["STOPPED"] if include_stopped else [])
                for status in statuses:
                    for page in client.get_paginator("list_tasks").paginate(
                        cluster=cluster_arn, desiredStatus=status
                    ):
                        task_arns.extend(page.get("taskArns", []))
                for batch in chunks(sorted(set(task_arns)), 100):
                    if not batch:
                        continue
                    response=client.describe_tasks(
                        cluster=cluster_arn, tasks=batch, include=["TAGS"]
                    )
                    for task in response.get("tasks", []):
                        started=normalize_aws_datetime(
                            task.get("startedAt"), task.get("createdAt")
                        )
                        if not started or not start <= started <= end:
                            continue
                        service_group=str(task.get("group") or "N/A")
                        service=(service_group.split(":", 1)[1]
                                 if service_group.startswith("service:")
                                 else service_group)
                        task_id=arn_name(task.get("taskArn"))
                        cluster_name=arn_name(cluster_arn)
                        eni={}
                        for attachment in task.get("attachments", []):
                            for detail in attachment.get("details", []):
                                eni[detail.get("name")]=detail.get("value")
                        task_tags={str(t.get("key", "")).lower(): str(t.get("value", ""))
                                   for t in task.get("tags", [])}
                        for container in task.get("containers", []):
                            record={
                                "aws_container_id": container.get("runtimeId") or "N/A",
                                "container_name": container.get("name") or "N/A",
                                "image": container.get("image") or "N/A",
                                "image_digest": container.get("imageDigest") or "N/A",
                                "cluster": cluster_name,
                                "service": service,
                                "task_id": task_id,
                                "task_definition": arn_name(task.get("taskDefinitionArn")),
                                "region": region,
                                "az": task.get("availabilityZone") or "N/A",
                                "launch_type": task.get("launchType") or task.get("capacityProviderName") or "N/A",
                                "status": container.get("lastStatus") or task.get("lastStatus") or "N/A",
                                "health": container.get("healthStatus") or task.get("healthStatus") or "N/A",
                                "started": started,
                                "stopped": normalize_aws_datetime(task.get("stoppedAt")),
                                "private_ip": eni.get("privateIPv4Address", "N/A"),
                                "host_private_dns": eni.get("privateDnsName", "N/A"),
                                "environment": val(task_tags, "environment", "env"),
                                "project": val(task_tags, "project", "service", "application"),
                                "cpu": task.get("cpu") or "N/A",
                                "memory": task.get("memory") or "N/A",
                            }
                            region_records.append(record)
            records.extend(region_records)
            region_counts[region]=len(region_records)
            if debug:
                print(f"DEBUG AWS ECS {region}: {len(region_records)} new container(s)")
        except Exception as error:
            region_counts[region]=0
            warnings.append(f"AWS ECS {region}: {type(error).__name__}: {error}")
    records.sort(key=lambda item:item["started"], reverse=True)
    return records, region_counts, warnings


def parse_dd_datetime(value):
    return normalize_aws_datetime(value)


def dd_tag_value(tags, *keys):
    mapping={}
    if isinstance(tags, dict):
        mapping={str(k).lower():str(v) for k,v in tags.items()}
    else:
        for item in tags or []:
            if ":" in str(item):
                key,value=str(item).split(":",1)
                mapping.setdefault(key.lower(), value)
    return val(mapping, *keys)


def datadog_containers(api, app, site, start, end, tag_filter, debug=False):
    """Collect Datadog containers started in the selected range."""
    headers={"DD-API-KEY":api,"DD-APPLICATION-KEY":app,"Accept":"application/json"}
    url=base(site)+"/api/v2/containers"
    cursor=None
    records=[]
    pages=0
    while True:
        params={"page[size]":1000,"sort":"started_at"}
        if tag_filter and tag_filter != "*":
            params["filter[tags]"]=tag_filter
        if cursor:
            params["page[cursor]"]=cursor
        response=req("GET", url, headers, params=params)
        pages += 1
        for item in response.get("data") or []:
            attributes=item.get("attributes") or {}
            started=parse_dd_datetime(
                attributes.get("started_at") or attributes.get("startedAt")
            )
            if not started or not start <= started <= end:
                continue
            tags=attributes.get("tags") or []
            records.append({
                "dd_container_id": str(item.get("id") or attributes.get("container_id") or "N/A"),
                "container_name": attributes.get("name") or attributes.get("container_name") or dd_tag_value(tags,"container_name") or "N/A",
                "image": attributes.get("image_name") or attributes.get("image") or dd_tag_value(tags,"image_name","image"),
                "cluster": dd_tag_value(tags,"ecs_cluster_name","kube_cluster_name","cluster_name"),
                "namespace": dd_tag_value(tags,"kube_namespace","namespace"),
                "pod": dd_tag_value(tags,"pod_name","kube_pod_name"),
                "service": dd_tag_value(tags,"service","ecs_service"),
                "task_id": dd_tag_value(tags,"ecs_task_arn","task_arn","task_id"),
                "host": attributes.get("host") or attributes.get("hostname") or dd_tag_value(tags,"host"),
                "region": dd_tag_value(tags,"region","aws_region"),
                "status": attributes.get("state") or attributes.get("status") or "N/A",
                "started": started,
                "environment": dd_tag_value(tags,"env","environment"),
            })
        pagination=(response.get("meta") or {}).get("pagination") or {}
        cursor=pagination.get("next_cursor") or pagination.get("after")
        if not cursor:
            break
    if debug:
        print(f"DEBUG Datadog containers: {len(records)} across {pages} page(s)")
    records.sort(key=lambda item:item["started"], reverse=True)
    return records


def normalized_container_id(value):
    return str(value or "").lower().replace("docker://", "").strip()


def correlate_containers(aws_records, dd_records):
    """Match AWS ECS and Datadog containers primarily by runtime container ID."""
    dd_index={}
    for item in dd_records:
        key=normalized_container_id(item["dd_container_id"])
        if key and key != "n/a":
            dd_index[key]=item
    matched_ids=set()
    output=[]
    for aws_item in aws_records:
        aws_id=normalized_container_id(aws_item["aws_container_id"])
        match=dd_index.get(aws_id)
        if not match and len(aws_id) >= 12:
            match=next((item for key,item in dd_index.items()
                        if key.startswith(aws_id) or aws_id.startswith(key)), None)
        if not match:
            match=next((item for item in dd_records
                        if item["container_name"] == aws_item["container_name"]
                        and item["cluster"] == aws_item["cluster"]
                        and abs((item["started"]-aws_item["started"]).total_seconds()) <= 300), None)
        if match:
            matched_ids.add(id(match))
        output.append({**aws_item,
            "dd_found":"YES" if match else "NO",
            "dd_container_id":match["dd_container_id"] if match else "N/A",
            "dd_host":match["host"] if match else "N/A",
            "dd_cluster":match["cluster"] if match else "N/A",
            "dd_pod":match["pod"] if match else "N/A",
            "dd_status":match["status"] if match else "N/A",
            "start_difference":abs(int((aws_item["started"]-match["started"]).total_seconds())) if match else None,
        })
    unmatched=[item for item in dd_records if id(item) not in matched_ids]
    return output, unmatched

def correlate(aws,events,uptime):
    for a in aws:
        needles=[a["id"],a["host"],a["private_dns"],a["asg"]];needles=[x.lower() for x in needles if x and x!="N/A"]
        ev=next((e for e in events if any(n in e["text"].lower() for n in needles)),None)
        up=next((u for u in uptime if u["host"].lower() in needles or any(n in u["host"].lower() for n in needles)),None)
        if ev and up:evidence="Uptime Metric + Historical Alert"
        elif ev:evidence="Historical Alert"
        elif up:evidence="Uptime Metric"
        else:evidence="Not Found"
        a.update({"dd_found":"YES" if ev or up else "NO","dd_evidence":evidence,"dd_host":up["host"] if up else "N/A","dd_boot":up["boot"] if up else None,
                  "event_id":ev["event_id"] if ev else "N/A","monitor_id":ev["monitor_id"] if ev else "N/A","alert_title":ev["title"] if ev else "N/A","alert_time":ev["time"] if ev else None,
                  "matched_value":next((n for n in needles if ev and n in ev["text"].lower()),a["id"] if up else "N/A")})
    return aws

def format_ist(value):
    """Format a datetime or Unix timestamp in India Standard Time."""
    parsed=normalize_aws_datetime(value)
    if not parsed:
        return "N/A"
    return parsed.astimezone(ZoneInfo("Asia/Kolkata")).strftime(FMT + " IST")

def sh(v):
    if isinstance(v,datetime):v=v.strftime(FMT)
    s="N/A" if v in (None,"") else str(v);return s if len(s)<=W else s[:W-3]+"..."
def table(h,rows):
    if not rows:print("No records found.");return
    rr=[[sh(v) for v in r] for r in rows];w=[min(max([len(h[i])]+[len(r[i]) for r in rr]),W) for i in range(len(h))];bar="+-"+"-+-".join("-"*x for x in w)+"-+"
    print(bar);print("| "+" | ".join(h[i].ljust(w[i]) for i in range(len(w)))+" |");print(bar)
    for r in rr:print("| "+" | ".join(r[i].ljust(w[i]) for i in range(len(w)))+" |")
    print(bar)
def html_value(value):
    """Return complete HTML value without truncation, with a hover title."""
    if isinstance(value, datetime):
        value=value.strftime(FMT)
    text="N/A" if value in (None, "") else str(value)
    escaped=html.escape(text)
    return f'<td class="full-value" title="{escaped}">{escaped}</td>'

def htable(title,h,rows):
    header=''.join(f'<th>{html.escape(x)}</th>' for x in h)
    body=''.join('<tr>'+''.join(html_value(v) for v in r)+'</tr>' for r in rows)
    if not body:
        body='<tr><td colspan="99">No records found</td></tr>'
    return f"<section><h2>{html.escape(title)}</h2><div class='scroll'><table><tr>{header}</tr>{body}</table></div></section>"
def safe_output_path(path_value):
    """Sanitize invalid Windows filename characters and create parent folder."""
    requested=Path(path_value).expanduser()
    safe_name=re.sub(r'[<>:"/\\|?*]', "_", requested.name).strip().rstrip(". ")
    if not safe_name:
        safe_name="new_hosts_full_details_report.html"
    if not safe_name.lower().endswith(".html"):
        safe_name += ".html"
    reserved={"CON","PRN","AUX","NUL",*(f"COM{i}" for i in range(1,10)),*(f"LPT{i}" for i in range(1,10))}
    if Path(safe_name).stem.upper() in reserved:
        safe_name="report_"+safe_name
    output=requested.parent/safe_name
    output.parent.mkdir(parents=True,exist_ok=True)
    return output

def report(path,meta,sections,stats,summary_message):
    css="body{font-family:Segoe UI;background:#f3f6fa;color:#172033;margin:0}.hero{background:linear-gradient(135deg,#102a43,#0b7285);color:white;padding:28px 5%}.wrap{max-width:1600px;margin:auto;padding:22px}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px}.card,section{background:white;border-radius:12px;box-shadow:0 3px 14px #183b5630;padding:18px;margin:18px 0}.value{font-size:28px;font-weight:700;color:#0b7285}.scroll{overflow:auto}table{border-collapse:collapse;width:100%;font-size:13px}th{background:#143d59;color:white}th,td{padding:9px;border:1px solid #d5dee8;vertical-align:top}th{white-space:nowrap}.full-value{white-space:normal;overflow-wrap:anywhere;word-break:break-word;min-width:150px;max-width:520px}tr:nth-child(even){background:#f6f9fc}h2{color:#143d59;border-left:5px solid #0b7285;padding-left:10px}.summary{background:#e7f7ef;border-left:6px solid #198754;padding:18px;border-radius:10px;font-size:18px;font-weight:700;margin:18px 0}.note{background:#fff4cc;border-left:5px solid #e0a800;padding:14px}"
    cards="".join(f"<div class=card><div class=value>{v}</div><div>{html.escape(k)}</div></div>" for k,v in stats.items());m="<br>".join(f"<b>{html.escape(k)}:</b> {html.escape(str(v))}" for k,v in meta.items())
    output_path=safe_output_path(path)
    output_path.write_text(f"<!doctype html><html><head><meta charset=utf-8><style>{css}</style></head><body><div class=hero><h1>AWS and Datadog New Hosts and Containers Report</h1>{m}</div><div class=wrap><div class=summary>{html.escape(summary_message)}</div><div class=cards>{cards}</div>{''.join(sections)}<div class=note>Datadog evidence combines system.uptime with historical Events API alerts. Historical Alert means the AWS instance ID, hostname, private DNS, or ASG was found in event content. Long values such as Private DNS and Creator ARN are shown in full and wrap across lines.</div></div></body></html>",encoding="utf-8")
    return output_path
def main():
    a=cli();load_env(a.env_file);start,end,tz,desc=rng(a);session=boto3.Session(profile_name=a.profile) if a.profile else boto3.Session();ident=session.client("sts").get_caller_identity();api=os.getenv("DD_API_KEY","");app=os.getenv("DD_APP_KEY","");site=a.site or os.getenv("DD_SITE") or "datadoghq.com"
    if not api or not app:raise SystemExit("DD_API_KEY and DD_APP_KEY required")
    print("="*120);print("AWS AND DATADOG NEW HOSTS CORRELATION - EVENTS API MODE");print("="*120);print(f"Account: {ident['Account']}\nRange: {desc}\nFrom: {start.astimezone(tz).strftime(FMT+' %Z')} ({start.strftime(FMT+' UTC')})\nTo: {end.astimezone(tz).strftime(FMT+' %Z')} ({end.strftime(FMT+' UTC')})")
    aws=[] if a.containers_only else aws_launches(session,a.regions,start,end,a.debug)
    events=[] if a.containers_only else dd_events(api,app,site,start,end,a.event_query,a.monitor_id,a.debug)
    uptime=[] if a.containers_only else dd_uptime(api,app,site,start,end,a.dd_filter,timedelta(minutes=a.boot_tolerance_minutes),a.debug)
    rows=[] if a.containers_only else correlate(aws,events,uptime)
    aws_containers,container_region_counts,container_warnings=aws_ecs_containers(
        session,a.regions,start,end,a.include_stopped_containers,a.debug
    )
    dd_containers=datadog_containers(api,app,site,start,end,a.dd_filter,a.debug)
    container_rows,dd_only_containers=correlate_containers(aws_containers,dd_containers)
    matched=sum(x["dd_found"]=="YES" for x in rows)
    matched_containers=sum(x["dd_found"]=="YES" for x in container_rows)
    summary_message=(f"Newly added resources found: {len(aws)} host(s) and "
                     f"{len(aws_containers)} AWS ECS container(s). Datadog found "
                     f"{matched} host match(es) and {matched_containers} container match(es).")
    print("\n" + "="*120)
    print("NEWLY ADDED HOSTS AND CONTAINERS FOUND - EXECUTIVE SUMMARY")
    print(summary_message)
    print("="*120)
    print(f"AWS Launches: {len(aws)} | Datadog Events: {len(events)} | Uptime Hosts: {len(uptime)} | Matched Hosts: {matched}")
    print(f"AWS ECS Containers: {len(aws_containers)} | Datadog Containers: {len(dd_containers)} | Matched Containers: {matched_containers}")
    for warning in container_warnings:
        print(f"WARNING: {warning}")
    h1=["#","Instance ID","AWS Host","Type","State","Region","AZ","Launch Time (IST)","ASG","Evidence"];r1=[[i,x["id"],x["host"],x["type"],x["state"],x["region"],x["az"],format_ist(x["launch"]),x["asg"],x["evidence"]] for i,x in enumerate(rows,1)]
    h2=["Instance ID","Datadog Found","DD Evidence","DD Host","DD Boot UTC","Event ID","Monitor ID","Alert Title","Alert Time","Matched Value"];r2=[[x["id"],x["dd_found"],x["dd_evidence"],x["dd_host"],x["dd_boot"],x["event_id"],x["monitor_id"],x["alert_title"],x["alert_time"],x["matched_value"]] for x in rows]
    h3=["Instance ID","Private IP","Private DNS","Environment","Project","Creator Name","Identity Type","Role Name","Session Name","Full Creator ARN","Principal ID"]
    r3=[[x["id"],x["private_ip"],x["private_dns"],x["env"],x["project"],x["creator"],x["creator_type"],x["creator_role"],x["creator_session"],x["creator_arn"],x["principal_id"]] for x in rows]
    h4=["#","Region","Cluster","Service","Task ID","Container Name","Container ID","Image","Status","Health","Started IST","Launch Type"]
    r4=[[i,x["region"],x["cluster"],x["service"],x["task_id"],x["container_name"],x["aws_container_id"],x["image"],x["status"],x["health"],format_ist(x["started"]),x["launch_type"]] for i,x in enumerate(aws_containers,1)]
    h5=["AWS Container ID","Container Name","AWS Cluster","AWS Service","Datadog Found","DD Container ID","DD Host","DD Cluster","DD Pod","DD Status","Start Difference Seconds"]
    r5=[[x["aws_container_id"],x["container_name"],x["cluster"],x["service"],x["dd_found"],x["dd_container_id"],x["dd_host"],x["dd_cluster"],x["dd_pod"],x["dd_status"],x["start_difference"]] for x in container_rows]
    h6=["DD Container ID","Container Name","Cluster","Namespace","Pod","Service","Host","Image","Status","Started IST","Region"]
    r6=[[x["dd_container_id"],x["container_name"],x["cluster"],x["namespace"],x["pod"],x["service"],x["host"],x["image"],x["status"],format_ist(x["started"]),x["region"]] for x in dd_only_containers]
    sections=[]
    report_sections=[
        ("1. AWS Launch Summary",h1,r1),
        ("2. Datadog Events and Uptime Correlation",h2,r2),
        ("3. Network and Ownership",h3,r3),
        ("4. AWS ECS Newly Started Containers",h4,r4),
        ("5. AWS to Datadog Container Correlation",h5,r5),
        ("6. Datadog-only Newly Started Containers",h6,r6),
    ]
    for title,h,r in report_sections:
        print("\n"+title);table(h,r);sections.append(htable(title,h,r))
    actual_output=report(a.output,{"AWS Account":ident['Account'],"Range":desc,"From (IST)":format_ist(start),"To (IST)":format_ist(end),"Datadog Site":site,"Event Query":a.event_query},sections,{"AWS New Hosts":len(aws),"Datadog Host Matches":matched,"AWS ECS New Containers":len(aws_containers),"Datadog Containers":len(dd_containers),"Container Matches":matched_containers,"Host Coverage":f"{(matched/len(aws)*100 if aws else 0):.1f}%","Container Coverage":f"{(matched_containers/len(aws_containers)*100 if aws_containers else 0):.1f}%"},summary_message)
    if actual_output.name != Path(a.output).name:
        print(f"\nWARNING: Invalid filename characters replaced: {Path(a.output).name} -> {actual_output.name}")
    print(f"\nHTML REPORT GENERATED: {actual_output.resolve()}")
if __name__=="__main__":main()
