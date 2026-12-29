#!/usr/bin/env python3
"""AWS Cloud Cost Intelligence & Root Cause Analysis Dashboard.

- Service MTD versus previous comparable MTD
- EC2 latest 7 days versus preceding 7 days (Cost Explorer resource limit)
- EKS cluster discovery in all configured Regions
- EKS regional control-plane/extended-support cost allocation by active cluster-hours
- CloudTrail creator evidence cached once per Region
- HTML output locally or in Lambda /tmp, optional S3 upload

EKS allocation is labelled Confirmed/Strong correlation/Estimated/Candidate. Cost Explorer
usually returns EKS control-plane cost by Region and usage type, not cluster resource ID.
Use CUR/Data Exports + Athena for authoritative historical cluster-level allocation.
"""
import argparse, boto3, html, json, os, re, time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from calendar import monthrange
from pathlib import Path
from botocore.config import Config
from botocore.exceptions import ProfileNotFound

CFG=Config(retries={'max_attempts':8,'mode':'adaptive'},connect_timeout=10,read_timeout=60)
METRIC=os.getenv('COST_METRIC','UnblendedCost')
ACCOUNT=os.getenv('AWS_ACCOUNT_NAME','AWS Account'); ACCOUNT_ID=os.getenv('AWS_ACCOUNT_ID','unknown')
REGIONS=[x.strip() for x in os.getenv('AWS_REGIONS','us-east-1,us-east-2').split(',') if x.strip()]
TOP_SERVICES=int(os.getenv('TOP_SERVICES','50')); DRILLDOWN_SERVICES=int(os.getenv('DRILLDOWN_SERVICES','10'))
RESOURCE_DAYS=min(int(os.getenv('RESOURCE_COMPARISON_DAYS','7')),7)
CT_DAYS=int(os.getenv('CLOUDTRAIL_LOOKBACK_DAYS','7')); CT_PAGES=int(os.getenv('MAX_CLOUDTRAIL_PAGES','8'))
MAX_INSTANCES=int(os.getenv('MAX_EC2_CANDIDATES','500'))
EXTENDED_VERSIONS={x.strip() for x in os.getenv('EKS_EXTENDED_SUPPORT_VERSIONS','').split(',') if x.strip()}
STANDARD_VERSIONS={x.strip() for x in os.getenv('EKS_STANDARD_SUPPORT_VERSIONS','').split(',') if x.strip()}
S3_BUCKET=os.getenv('S3_BUCKET','');S3_PREFIX=os.getenv('S3_PREFIX','aws-billing-rca').strip('/')
PRESIGN_SECONDS=int(os.getenv('PRESIGN_SECONDS','604800'))
RCA_MIN_USD=float(os.getenv('RCA_MIN_USD','10')); RCA_MIN_PERCENT=float(os.getenv('RCA_MIN_PERCENT','5'))
PREFIX={'USE1':'us-east-1','USE2':'us-east-2','USW1':'us-west-1','USW2':'us-west-2','APS3':'ap-south-1','APS1':'ap-southeast-1','APS2':'ap-southeast-2','APN1':'ap-northeast-1','APN2':'ap-northeast-2','EU':'eu-west-1','EUC1':'eu-central-1'}

def log(x): print(f'[{datetime.now():%H:%M:%S}] {x}',flush=True)
def esc(x): return html.escape(str(x if x is not None else ''),quote=True)
def usd(x): return f'${x:,.2f}'
def pc(x): return 'New cost' if x is None else f'{x:+.2f}%'
def tagmap(xs): return {x.get('Key',''):x.get('Value','') for x in xs or []}
def region_from_usage(u): return PREFIX.get(u.split('-')[0],REGIONS[0])

def session():
 profile=(os.getenv('AWS_PROFILE') or '').strip()
 if profile.lower() in {'your-profile-name','profile-name','your_profile_name','none','null'}:
  log(f'Ignoring placeholder AWS_PROFILE={profile!r}; using Lambda/default credential chain');os.environ.pop('AWS_PROFILE',None);profile=''
 if profile:
  available=boto3.Session().available_profiles
  if profile not in available:
   log(f'Profile {profile!r} not found; falling back to Lambda/default credential chain');os.environ.pop('AWS_PROFILE',None);profile=''
 try:return boto3.Session(profile_name=profile) if profile else boto3.Session()
 except ProfileNotFound:os.environ.pop('AWS_PROFILE',None);return boto3.Session()

def ce_query(ce,start,end,groups=None,flt=None,resource=False):
 p={'TimePeriod':{'Start':start.isoformat(),'End':end.isoformat()},'Granularity':'DAILY','Metrics':[METRIC]}
 if groups:p['GroupBy']=[{'Type':'DIMENSION','Key':x} for x in groups]
 if flt:p['Filter']=flt
 method=ce.get_cost_and_usage_with_resources if resource else ce.get_cost_and_usage
 daily=defaultdict(float);grouped=defaultdict(float)
 while True:
  r=method(**p)
  for period in r.get('ResultsByTime',[]):
   day=period['TimePeriod']['Start']
   if groups:
    for g in period.get('Groups',[]):
     keys=tuple(x or 'Unspecified' for x in g.get('Keys',[]));value=float(g.get('Metrics',{}).get(METRIC,{}).get('Amount',0));grouped[(day,)+keys]+=value;daily[day]+=value
   else:daily[day]+=float(period.get('Total',{}).get(METRIC,{}).get('Amount',0))
  token=r.get('NextPageToken')
  if not token:break
  p['NextPageToken']=token
 return daily,grouped

def aggregate(grouped,n):
 out=defaultdict(float)
 for key,value in grouped.items():out[key[1:1+n]]+=value
 return out

def compare(ce,start,end,previous_start,previous_end,groups,flt=None):
 current=aggregate(ce_query(ce,start,end,groups,flt)[1],len(groups));previous=aggregate(ce_query(ce,previous_start,previous_end,groups,flt)[1],len(groups));rows=[]
 for key in set(current)|set(previous):
  c,p=current.get(key,0),previous.get(key,0);rows.append({'key':key,'current':c,'previous':p,'difference':c-p,'change':None if p==0 else (c-p)/abs(p)*100})
 return rows

def cloudtrail_cache(s,skip):
 cache={r:[] for r in REGIONS};errors=[]
 if skip:return cache,errors
 start=datetime.now(timezone.utc)-timedelta(days=CT_DAYS)
 for rg in REGIONS:
  log(f'Caching CloudTrail once for {rg}')
  try:
   ct=s.client('cloudtrail',region_name=rg,config=CFG);token=None
   for _ in range(CT_PAGES):
    kw={'StartTime':start,'MaxResults':50}
    if token:kw['NextToken']=token
    response=ct.lookup_events(**kw)
    for item in response.get('Events',[]):
     if item.get('EventName') not in {'RunInstances','CreateCluster','CreateNodegroup','UpdateNodegroupConfig','UpdateClusterVersion'}:continue
     raw=item.get('CloudTrailEvent','')
     try:detail=json.loads(raw)
     except Exception:detail={}
     identity=detail.get('userIdentity',{});issuer=identity.get('sessionContext',{}).get('sessionIssuer',{})
     cache[rg].append({'text':(raw+json.dumps(item.get('Resources',[]))).lower(),'event':item.get('EventName',''),'time':item.get('EventTime').isoformat() if item.get('EventTime') else '','actor':identity.get('userName') or identity.get('arn') or item.get('Username') or 'Unknown','role':issuer.get('userName') or issuer.get('arn') or ''})
    token=response.get('NextToken')
    if not token:break
    time.sleep(.55)
  except Exception as exc:errors.append(f'CloudTrail {rg}: {exc}')
 return cache,errors

def find_event(cache,rg,resource,event_names):
 matches=[x for x in cache.get(rg,[]) if resource.lower() in x['text'] and x['event'] in event_names]
 return sorted(matches,key=lambda x:x['time'])[0] if matches else {}

def project_costs(ce,start,end):
 """Current MTD cost grouped by activated cost-allocation tag Project."""
 rows=[];errors=[]
 try:
  _,grouped=ce_query(ce,start,end,['TAG'],{'Tags':{'Key':'Project','Values':['']}})
  # The empty-value tag filter is not consistently supported, so fall back to direct TAG grouping.
  values=aggregate(grouped,1)
  for key,value in values.items():
   raw=key[0];name=raw.split('$',1)[-1] if '$' in raw else raw
   if name and name not in {'Project$','No tag key: Project','Unspecified'}:rows.append({'project':name,'cost':value})
 except Exception:
  try:
   _,grouped=ce_query(ce,start,end,['TAG'])
   values=aggregate(grouped,1)
   for key,value in values.items():
    raw=key[0]
    if raw.startswith('Project$'):
     name=raw.split('$',1)[1] or 'Untagged';rows.append({'project':name,'cost':value})
  except Exception as exc:errors.append(f'Project cost tag query unavailable: {exc}')
 return sorted(rows,key=lambda x:x['cost'],reverse=True),errors

def service_and_usage(ce,cs,end,ps,pe):
 services=[]
 for x in compare(ce,cs,end,ps,pe,['SERVICE']):services.append({'service':x['key'][0],**{k:x[k] for k in ('current','previous','difference','change')}})
 services.sort(key=lambda x:x['current'],reverse=True);breakdowns={};errors=[]
 for svc in sorted(services,key=lambda x:x['difference'],reverse=True)[:DRILLDOWN_SERVICES]:
  try:
   flt={'Dimensions':{'Key':'SERVICE','Values':[svc['service']]}};rows=[]
   for x in compare(ce,cs,end,ps,pe,['USAGE_TYPE','OPERATION'],flt):rows.append({'usage_type':x['key'][0],'operation':x['key'][1],**{k:x[k] for k in ('current','previous','difference','change')}})
   breakdowns[svc['service']]=sorted(rows,key=lambda x:abs(x['difference']),reverse=True)[:15]
  except Exception as exc:errors.append(f'Usage breakdown {svc["service"]}: {exc}')
 return services,breakdowns,errors

def ec2_resource_cost(ce,start,end):
 flt={'Dimensions':{'Key':'SERVICE','Values':['Amazon Elastic Compute Cloud - Compute']}}
 return aggregate(ce_query(ce,start,end,['RESOURCE_ID'],flt,True)[1],1)

def ec2_inventory(s,cache,previous,current,current_start):
 rows=[];errors=[]
 for rg in REGIONS:
  try:
   ec2=s.client('ec2',region_name=rg,config=CFG)
   for page in ec2.get_paginator('describe_instances').paginate():
    for reservation in page.get('Reservations',[]):
     for instance in reservation.get('Instances',[]):
      if len(rows)>=MAX_INSTANCES:return rows,errors
      rid=instance['InstanceId'];tags=tagmap(instance.get('Tags'));launched=instance.get('LaunchTime');event=find_event(cache,rg,rid,{'RunInstances'});p=previous.get((rid,),0);c=current.get((rid,),0)
      rows.append({'id':rid,'name':tags.get('Name','Unnamed'),'type':instance.get('InstanceType',''),'state':instance.get('State',{}).get('Name',''),'region':rg,'az':instance.get('Placement',{}).get('AvailabilityZone',''),'previous':p,'current':c,'difference':c-p,'launch':launched.isoformat() if launched else '','age':(datetime.now(timezone.utc)-launched).days if launched else '','new':'Yes' if launched and launched.date()>=current_start else 'No','owner':tags.get('Owner',''),'environment':tags.get('Environment',''),'project':tags.get('Project',''),'application':tags.get('Application',''),'created_by':event.get('actor','Not found'),'role':event.get('role','')})
  except Exception as exc:errors.append(f'EC2 {rg}: {exc}')
 return rows,errors

def eks_usage_map(breakdowns):
 service=next((k for k in breakdowns if 'Kubernetes' in k),None);regional=defaultdict(lambda:defaultdict(lambda:{'current':0.0,'previous':0.0}))
 if not service:return regional,service
 for row in breakdowns[service]:
  usage=row['usage_type'];rg=region_from_usage(usage);kind='extended' if 'extendedsupport' in usage.lower() else ('per_cluster' if 'percluster' in usage.lower() else 'other')
  regional[rg][kind]['current']+=row['current'];regional[rg][kind]['previous']+=row['previous']
 return regional,service

def lifecycle(version):
 if version in EXTENDED_VERSIONS:return 'Extended Support'
 if version in STANDARD_VERSIONS:return 'Standard Support'
 return 'Lifecycle validation required'

def active_hours(created,start,end):
 if not created:return max(0,(end-start).days*24)
 begin=max(created.date(),start);return max(0,(end-begin).days*24)

def allocate(total,clusters,hour_key,eligible=None):
 candidates=[x for x in clusters if eligible is None or eligible(x)]
 denominator=sum(x[hour_key] for x in candidates)
 return {x['cluster']:(total*x[hour_key]/denominator if denominator else 0.0) for x in candidates}

def eks_inventory(s,cache,regional,cs,end,ps,pe):
 rows=[];errors=[]
 for rg in REGIONS:
  try:
   eks=s.client('eks',region_name=rg,config=CFG);names=[]
   for page in eks.get_paginator('list_clusters').paginate():names.extend(page.get('clusters',[]))
   local=[]
   for name in names:
    cluster=eks.describe_cluster(name=name)['cluster'];created=cluster.get('createdAt');tags=cluster.get('tags',{});event=find_event(cache,rg,name,{'CreateCluster'});nodegroups=[]
    for page in eks.get_paginator('list_nodegroups').paginate(clusterName=name):nodegroups.extend(page.get('nodegroups',[]))
    local.append({'cluster':name,'region':rg,'version':cluster.get('version',''),'support':lifecycle(cluster.get('version','')),'status':cluster.get('status',''),'created':created.isoformat() if created else '','current_hours':active_hours(created,cs,end),'previous_hours':active_hours(created,ps,pe),'nodegroups':', '.join(nodegroups) if nodegroups else 'No managed node groups','owner':tags.get('Owner',''),'environment':tags.get('Environment',''),'project':tags.get('Project',''),'created_by':event.get('actor','Not found')})
   ext_current=regional[rg]['extended']['current'];ext_previous=regional[rg]['extended']['previous'];base_current=regional[rg]['per_cluster']['current'];base_previous=regional[rg]['per_cluster']['previous']
   explicitly_eligible=lambda x:x['support']=='Extended Support'
   eligible_count=sum(1 for x in local if explicitly_eligible(x));candidate_fn=explicitly_eligible if eligible_count else None
   base_cur=allocate(base_current,local,'current_hours');base_prev=allocate(base_previous,local,'previous_hours');ext_cur=allocate(ext_current,local,'current_hours',candidate_fn);ext_prev=allocate(ext_previous,local,'previous_hours',candidate_fn)
   for item in local:
    item['base_current']=base_cur.get(item['cluster'],0);item['base_previous']=base_prev.get(item['cluster'],0);item['extended_current']=ext_cur.get(item['cluster'],0);item['extended_previous']=ext_prev.get(item['cluster'],0);item['allocated_current']=item['base_current']+item['extended_current'];item['allocated_previous']=item['base_previous']+item['extended_previous'];item['allocated_difference']=item['allocated_current']-item['allocated_previous']
    if not local:item['confidence']='No cluster found'
    elif len(local)==1:item['confidence']='Strong correlation'
    elif eligible_count:item['confidence']='Estimated - version eligibility and active hours'
    else:item['confidence']='Candidate - lifecycle versions not configured'
    rows.append(item)
  except Exception as exc:errors.append(f'EKS {rg}: {exc}')
 return rows,errors


def premium_charge_report(ce,start,end):
 rows=[];errors=[];keywords=('support','marketplace','premium','subscription','upfront','tax','domain','registrar','aws iq')
 try:
  _,grouped=ce_query(ce,start,end,['SERVICE','RECORD_TYPE']);totals=aggregate(grouped,2)
  for (service,record_type),cost in totals.items():
   label=f'{service} {record_type}'.lower()
   if cost>0 and any(word in label for word in keywords):
    category=next((word.title() for word in keywords if word in label),'Premium / Special')
    rows.append({'category':category,'service':service,'record_type':record_type,'cost':cost})
 except Exception as exc:errors.append(f'Premium/special charge query unavailable: {exc}')
 return sorted(rows,key=lambda x:x['cost'],reverse=True),errors

def daily_top_service_report(ce,start,end,previous_start,previous_end,top_n=8):
 errors=[]
 try:
  _,cg=ce_query(ce,start,end,['SERVICE']);_,pg=ce_query(ce,previous_start,previous_end,['SERVICE'])
  current=defaultdict(float);previous=defaultdict(float);totals=defaultdict(float)
  cdays=sorted({k[0] for k in cg});pdays=sorted({k[0] for k in pg})
  for (day,service),cost in cg.items():current[(day,service)]+=cost;totals[service]+=cost
  for (day,service),cost in pg.items():previous[(day,service)]+=cost
  services=[x[0] for x in sorted(totals.items(),key=lambda x:x[1],reverse=True)[:top_n]];rows=[]
  for i,day in enumerate(cdays):
   pday=pdays[i] if i<len(pdays) else '';row={'date':day,'previous_date':pday,'total':0.0,'previous_total':0.0,'services':{}}
   for service in services:
    cur=current.get((day,service),0);prev=previous.get((pday,service),0) if pday else 0;delta=cur-prev
    row['services'][service]={'current':cur,'previous':prev,'delta':delta};row['total']+=cur;row['previous_total']+=prev
   rows.append(row)
  return {'services':services,'rows':rows},errors
 except Exception as exc:return {'services':[],'rows':[]},[f'Daily top-service query unavailable: {exc}']

def short_service_name(name):
 replacements={'Amazon Elastic Compute Cloud - Compute':'EC2 Compute','Amazon Simple Storage Service':'S3','Amazon Elastic Container Service for Kubernetes':'EKS','AmazonCloudWatch':'CloudWatch','Elastic Load Balancing':'ELB'}
 return replacements.get(name,name.replace('Amazon ','').replace('AWS ',''))

def premium_daily_html(data):
 premiums=data.get('premium_charges',[]);daily=data.get('daily_top_services',{'services':[],'rows':[]});services=daily.get('services',[]);rows=daily.get('rows',[])
 premium_total=sum(x.get('cost',0) for x in premiums)
 prows=[{'category':x.get('category',''),'service':x.get('service',''),'record_type':x.get('record_type',''),'cost':usd(x.get('cost',0))} for x in premiums[:20]]
 ptable=table([('category','Charge Category'),('service','AWS Service'),('record_type','Record Type'),('cost','Selected Period Cost')],prows)
 headers=''.join(f'<th><div class="date-head">{esc(row.get("date",""))}</div><small>vs {esc(row.get("previous_date",""))}</small></th>' for row in rows)
 body=[]
 for service in services:
  cells=[]
  for row in rows:
   item=row.get('services',{}).get(service,{});cur=item.get('current',0);prev=item.get('previous',0);delta=item.get('delta',0)
   cls='cost-up' if delta>0 else ('cost-down' if delta<0 else 'cost-flat');label='UP' if delta>0 else ('DOWN' if delta<0 else 'SAME')
   cells.append(f'<td><span class="{cls}">{label} {usd(cur)}</span><small class="compare">Prev {usd(prev)}<br>Delta {usd(delta)}</small></td>')
  body.append(f'<tr><th class="service-name">{esc(short_service_name(service))}</th>{"".join(cells)}</tr>')
 total_cells=''.join(f'<td><b>{usd(row.get("total",0))}</b><small class="compare">Prev {usd(row.get("previous_total",0))}</small></td>' for row in rows)
 body.append(f'<tr class="total-row"><th class="service-name">ALL SERVICES TOTAL</th>{total_cells}</tr>')
 dtable=f'<div class="table-wrap daily-matrix"><table><thead><tr><th class="service-name">AWS Service</th>{headers}</tr></thead><tbody>{"".join(body) or "<tr><td>No daily data returned</td></tr>"}</tbody></table></div>'
 highest=max(rows,key=lambda x:x.get('total',0),default={});high=f"{highest.get('date','N/A')} ({usd(highest.get('total',0))})" if highest else 'N/A'
 return f"""<div class="cards executive-extra"><div class="card"><div class="label">PREMIUM / SPECIAL CHARGES</div><div class="value">{usd(premium_total)}</div><p>Support, Marketplace, subscription, upfront, tax and premium charges.</p></div><div class="card"><div class="label">HIGHEST COST DAY</div><div class="value">{esc(high)}</div><p>Highest daily cost in the selected period.</p></div><div class="card"><div class="label">SERVICES TRACKED</div><div class="value">{len(services)}</div><p>Top services shown as rows.</p></div><div class="card"><div class="label">INCREASE INDICATOR</div><div class="value"><span class="cost-up">UP Bold Red</span></div><p>Higher than the comparable prior-period day.</p></div></div><div class="panel" style="margin-top:12px"><h2>PREMIUM, SUPPORT &amp; SPECIAL CHARGES</h2>{ptable}</div><div class="panel" style="margin-top:12px"><h2>DAY-WISE COST OF TOP AWS SERVICES</h2><p class="section-note">AWS services are shown on the left and dates across the top. Red bold cells increased versus the comparable prior-period day.</p>{dtable}</div>"""

def table(columns,rows):
 head=''.join(f'<th>{esc(label)}</th>' for key,label in columns);body=[]
 for row in rows:body.append('<tr>'+''.join(f'<td>{row.get(key,"") if key.endswith("_html") else esc(row.get(key,""))}</td>' for key,label in columns)+'</tr>')
 return f'<div class="table-wrap"><table><thead><tr>{head}</tr></thead><tbody>{"".join(body) or f"<tr><td colspan={len(columns)}>No data returned</td></tr>"}</tbody></table></div>'

def ec2_resource_ids_for_usage(usage_type,instances):
 target_region=region_from_usage(usage_type)
 match=re.search(r'(?:BoxUsage|SpotUsage):([A-Za-z0-9.]+)',usage_type)
 target_type=match.group(1) if match else None
 ids=[]
 for item in instances:
  if item.get('region')!=target_region:continue
  if target_type and item.get('type')!=target_type:continue
  ids.append(f"{item['id']} ({item.get('name') or 'Unnamed'})")
 return ', '.join(ids[:30]) if ids else 'No matching resource ID found'

def plain_language_rca(data):
 """Explainable RCA engine: ranks cost deltas, links usage/resources and writes layman-language findings."""
 services=sorted(data.get('services',[]),key=lambda x:x.get('difference',0),reverse=True)
 positive=[x for x in services if x.get('difference',0)>0]
 total_delta=data['current_total']-data['previous_total'];findings=[]
 if total_delta>0:
  findings.append({'title':'What changed overall','severity':'High','text':f"AWS spending increased by {usd(total_delta)} for the same {data['elapsed_days']} elapsed day(s). Current spend is {usd(data['current_total'])}, compared with {usd(data['previous_total'])} previously."})
 elif total_delta<0:
  findings.append({'title':'What changed overall','severity':'Good','text':f"AWS spending decreased by {usd(abs(total_delta))} for the same {data['elapsed_days']} elapsed day(s)."})
 else:
  findings.append({'title':'What changed overall','severity':'Good','text':'No overall billing change was detected for the comparable periods.'})
 accounted=sum(x['difference'] for x in positive)
 for rank,svc in enumerate(positive[:5],1):
  if svc['difference']<RCA_MIN_USD and (svc.get('change') or 0)<RCA_MIN_PERCENT:continue
  share=(svc['difference']/accounted*100) if accounted else 0;breakdown=sorted([x for x in data.get('breakdowns',{}).get(svc['service'],[]) if x['difference']>0],key=lambda x:x['difference'],reverse=True);driver=breakdown[0] if breakdown else None
  driver_text=f" The main billing line was {driver['usage_type']} / {driver['operation']}, which increased by {usd(driver['difference'])}." if driver else ''
  resource_text=''
  recommendation='Confirm the business owner and recent change, then remove, stop, schedule, or right-size capacity that is not required.'
  if svc['service']=='Amazon Elastic Compute Cloud - Compute':
   candidates=sorted([x for x in data.get('ec2',[]) if x.get('difference',0)>0 or x.get('new')=='Yes'],key=lambda x:x.get('difference',0),reverse=True)[:5]
   if candidates:resource_text=' Related EC2 evidence: '+', '.join(f"{x['id']} ({x.get('name') or 'Unnamed'}, {x.get('type')}, {x.get('region')})" for x in candidates)+'.'
   recommendation='Review newly launched and higher-cost instances, validate the owner and purpose tags, and stop, schedule, or right-size unused capacity.'
  elif 'Kubernetes' in svc['service']:
   clusters=sorted(data.get('eks',[]),key=lambda x:x.get('allocated_difference',0),reverse=True)[:5]
   if clusters:resource_text=' Related EKS evidence: '+', '.join(f"{x['cluster']} ({x['region']}, Kubernetes {x['version']}, {x['support']})" for x in clusters)+'.'
   recommendation='Review clusters in Extended Support, upgrade eligible Kubernetes versions, and validate unnecessary clusters or node-group capacity.'
  elif 'Storage' in svc['service'] or 'S3' in svc['service']:
   recommendation='Review storage growth, request volume, replication, incomplete multipart uploads, lifecycle rules, and storage classes.'
  elif 'RDS' in svc['service'] or 'Relational Database' in svc['service']:
   recommendation='Review database class, storage growth, Multi-AZ need, idle databases, backups, and reservation coverage.'
  findings.append({'title':f"X-factor #{rank}: {svc['service']}",'severity':'High' if rank==1 else 'Medium','text':f"This service increased by {usd(svc['difference'])} ({pc(svc['change'])}) and explains about {share:.1f}% of total positive service increases.{driver_text}{resource_text} Recommended action: {recommendation}"})
 new_instances=[x for x in data.get('ec2',[]) if x.get('new')=='Yes']
 new_services=[x for x in services if x.get('previous',0)==0 and x.get('current',0)>0]
 if new_instances or new_services:
  parts=[]
  if new_instances:parts.append(f"{len(new_instances)} newly launched EC2 instance candidate(s)")
  if new_services:parts.append(f"{len(new_services)} newly billed service(s)")
  findings.append({'title':'New cost evidence','severity':'Medium','text':' and '.join(parts)+' were found. Review the detailed resource tables for IDs, owners, Regions, launch dates, and billed amounts.'})
 return findings

def impact_level(change, difference):
 if difference<=0:return ('Within Range','impact-ok','green')
 pct_value=change or 0
 if pct_value>=30 or difference>=1000:return ('High Increase','impact-high','red')
 if pct_value>=10 or difference>=250:return ('Moderate Increase','impact-medium','amber')
 if pct_value>=3 or difference>=50:return ('Low Increase','impact-low','blue')
 return ('Within Range','impact-ok','green')

def service_badge(service):
 q=service.lower()
 if 'compute cloud' in q:return ('EC2','#ed8b00')
 if 'kubernetes' in q:return ('EKS','#3467b2')
 if 'cloudwatch' in q:return ('CW','#d42b76')
 if 'load balancing' in q:return ('ELB','#6840a4')
 if 'relational database' in q or 'rds' in q:return ('RDS','#2f77b5')
 if 'simple storage' in q or 's3' in q:return ('S3','#278a52')
 if 'lambda' in q:return ('L','#ed8b00')
 return ('AWS','#526b86')

def dashboard(d):
 services=sorted(d.get('services',[]),key=lambda x:x.get('difference',0),reverse=True)
 positive=[x for x in services if x.get('difference',0)>0]
 total_previous=d.get('previous_total',0);total_current=d.get('current_total',0);impact=total_current-total_previous
 impact_pct=(impact/abs(total_previous)*100) if total_previous else None
 elapsed=max(1,d.get('elapsed_days',1));days=d.get('days_in_current_month') or monthrange(datetime.now(timezone.utc).year,datetime.now(timezone.utc).month)[1]
 projected=d.get('projected_month_end') or total_current/elapsed*days
 projected_impact=projected-total_current
 generated=datetime.now(timezone.utc);rca_id=f"RCA-{generated:%Y%m%d}-001"
 accounted=sum(x['difference'] for x in positive) or 1
 top=positive[:5]
 colors=['#ef8b00','#3769b0','#d42979','#6b3bac','#1f9b77']
 def short_service(name):
  replacements={'Amazon Elastic Compute Cloud - Compute':'Amazon EC2 - Compute','Amazon Elastic Container Service for Kubernetes':'Amazon EKS - Kubernetes','AmazonCloudWatch':'Amazon CloudWatch','Elastic Load Balancing':'Elastic Load Balancing'}
  return replacements.get(name,name)
 def usage_for(service):return sorted(d.get('breakdowns',{}).get(service,[]),key=lambda x:x.get('difference',0),reverse=True)
 def resources_for(service):
  if service=='Amazon Elastic Compute Cloud - Compute':
   rows=sorted(d.get('ec2',[]),key=lambda x:x.get('difference',0),reverse=True)[:5]
   return [f"{x.get('id','')} | {x.get('name') or 'Unnamed'} | {x.get('type') or 'Unknown type'} | {x.get('region','')}" for x in rows]
  if 'Kubernetes' in service:
   rows=sorted(d.get('eks',[]),key=lambda x:x.get('allocated_difference',0),reverse=True)[:5]
   return [f"{x.get('cluster','')} | K8s {x.get('version','')} | {x.get('region','')} | {x.get('support','')}" for x in rows]
  return [f"{x.get('usage_type','')} | {x.get('operation','')}" for x in usage_for(service)[:5]]
 def driver_text(service):
  u=usage_for(service)
  if not u:return 'Higher usage was detected; review the detailed billing line items.'
  x=u[0];return f"Increase in {x.get('usage_type','usage')} ({x.get('operation','operation')}) by {usd(x.get('difference',0))}."
 def recommendation(service):
  q=service.lower()
  if 'compute cloud' in q:return 'Validate new and high-cost instances; stop, schedule, or right-size unused capacity.'
  if 'kubernetes' in q:return 'Upgrade Extended Support clusters and review cluster/node-group capacity.'
  if 'cloudwatch' in q:return 'Review logs, custom metrics, retention, and PutLogEvents volume.'
  if 'load balancing' in q:return 'Review LCU usage, processed bytes, active connections, and idle load balancers.'
  return 'Validate the owner, change event, business purpose, and usage growth; optimize or remove unnecessary spend.'
 findings=plain_language_rca(d) if 'plain_language_rca' in globals() else []
 executive=(findings[0]['text'] if findings else f"AWS spending changed by {usd(impact)} for the comparable period.")
 service_rows=[]
 for x in services:
  share=x['difference']/accounted*100 if x['difference']>0 else 0
  service_rows.append({'service':short_service(x['service']),'previous':usd(x['previous']),'current':usd(x['current']),'increase':usd(x['difference']),'change':pc(x['change']),'share':f'{share:.1f}%'})
 total_positive=sum(x['difference'] for x in positive)
 service_rows.append({'service':'TOTAL','previous':usd(total_previous),'current':usd(total_current),'increase':usd(impact),'change':pc(impact_pct),'share':'100.0%'})
 driver_cards=[]
 for i,x in enumerate(top):
  share=x['difference']/accounted*100
  badge,badge_color=service_badge(x['service']);impact_label,impact_class,_=impact_level(x.get('change'),x['difference'])
  driver_cards.append(f"""<div class="driver"><span class="rank">{i+1}</span><span class="service-logo" style="background:{badge_color}">{badge}</span><div><b>{esc(short_service(x['service']))}</b><div class="bad">+ {usd(x['difference'])} ({pc(x['change'])})</div><div>{share:.1f}% of total positive increase</div><small>{esc(driver_text(x['service']))}</small><div><span class="impact-pill {impact_class}">{impact_label}</span></div></div></div>""")
 detail_cards=[]
 for i,x in enumerate(top):
  rs=resources_for(x['service']);items=''.join(f'<li>{esc(r)}</li>' for r in rs) or '<li>No resource ID returned</li>'
  badge,badge_color=service_badge(x['service']);impact_label,impact_class,_=impact_level(x.get('change'),x['difference'])
  detail_cards.append(f"""<div class="svc-card"><div class="svc-title"><span class="service-logo" style="background:{badge_color}">{badge}</span><b>{esc(short_service(x['service']))}</b></div><div><b>Increase:</b> {usd(x['difference'])} ({pc(x['change'])})</div><h4>Key Driver</h4><p>{esc(driver_text(x['service']))}</p><h4>Top Resources / IDs / Types</h4><ul>{items}</ul><div><span class="impact-pill {impact_class}">Impact Type: {impact_label}</span></div></div>""")
 max_current=max([max(x['current'],x['previous']) for x in top] or [1])
 chart_groups=[]
 for x in top:
  previous_height=max(2,x['previous']/max_current*180);current_height=max(2,x['current']/max_current*180);increase_height=max(2,max(x['difference'],0)/max_current*180);line_level=min(95,max(5,(x.get('change') or 0)))
  chart_groups.append(f"""<div class="chart-group"><div class="chart-bars"><span class="chart-bar previous-bar" style="height:{previous_height:.1f}px" title="Previous {usd(x['previous'])}"></span><span class="chart-bar current-bar" style="height:{current_height:.1f}px" title="Current {usd(x['current'])}"></span><span class="chart-bar increase-bar" style="height:{increase_height:.1f}px" title="Increase {usd(x['difference'])}"></span><span class="line-dot" style="bottom:{line_level:.1f}%" title="Increase {pc(x.get('change'))}"></span></div><div class="chart-label">{esc(short_service(x['service']).replace('Amazon ','')[:18])}</div></div>""")
 bars='<div class="chart-legend"><span><i class="legend previous-bar"></i>Previous</span><span><i class="legend current-bar"></i>Current</span><span><i class="legend increase-bar"></i>Increase</span><span><i class="legend line-legend"></i>Increase %</span></div><div class="cost-chart">'+''.join(chart_groups)+'</div>'
 recs=''.join(f'<div class="rec"><b>{esc(short_service(x["service"]))}</b><span>{esc(recommendation(x["service"]))}</span></div>' for x in top)
 root_paragraphs=[]
 root_paragraphs.append(f"For the comparable {elapsed}-day period, AWS spend {'increased' if impact>=0 else 'decreased'} from {usd(total_previous)} to {usd(total_current)}, a net change of {usd(impact)} ({pc(impact_pct)}).")
 for x in top[:3]:
  evidence=driver_text(x['service']);root_paragraphs.append(f"{short_service(x['service'])} was a leading cost driver, increasing by {usd(x['difference'])}. {evidence}")
 root_paragraphs.append('The resource names, IDs, instance types, Regions, usage types, and available CloudTrail evidence shown in this report should be validated with service owners before remediation.')
 root_html=''.join(f'<p>{esc(x)}</p>' for x in root_paragraphs)
 timeline=[]
 for x in sorted(d.get('ec2',[]),key=lambda z:z.get('launch',''),reverse=True):
  if x.get('new')=='Yes':timeline.append(f"{x.get('launch','')[:16].replace('T',' ')} — EC2 {x.get('id')} ({x.get('name') or 'Unnamed'}, {x.get('type')}) launched")
 timeline_html=''.join(f'<li>{esc(x)}</li>' for x in timeline[:8]) or '<li>No newly launched EC2 event identified in the comparison window.</li>'
 premium_daily_section=premium_daily_html(d)
 css="""*{box-sizing:border-box}body{margin:0;background:#eef3f8;font-family:Segoe UI,Arial;color:#14243a;font-size:12px}.report{max-width:1500px;margin:auto;background:#fff}.hero{background:#071f3d;color:#fff;padding:20px 28px;display:flex;justify-content:space-between}.hero h1{margin:0;font-size:28px}.hero p{margin:5px 0}.meta{text-align:right}.main{padding:16px}.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}.card,.panel,.svc-card{border:1px solid #d5dee9;border-radius:8px;background:#fff;padding:15px}.label,h2,h3,h4{color:#173a63}.value{font-size:25px;font-weight:800;margin:7px 0}.bad{color:#c72b22}.good{color:#118650}.two{display:grid;grid-template-columns:3fr 2fr;gap:12px;margin-top:12px}.panel h2{font-size:15px;margin:0 0 12px}.driver{display:grid;grid-template-columns:28px 38px 1fr;gap:8px;align-items:start;margin:11px 0}.rank{background:#d7232f;color:white;border-radius:50%;width:25px;height:25px;text-align:center;padding-top:5px;font-weight:700}.icon{color:white;width:34px;height:34px;display:inline-flex;align-items:center;justify-content:center}.service-logo{color:white;width:38px;height:38px;display:inline-flex;align-items:center;justify-content:center;border-radius:5px;font-size:10px;font-weight:800;letter-spacing:.4px}.impact-pill{display:inline-block;margin-top:7px;padding:4px 8px;border-radius:999px;font-size:10px;font-weight:800}.impact-high{background:#ffd9d4;color:#a92118}.impact-medium{background:#ffedb0;color:#805600}.impact-low{background:#dcecff;color:#15548b}.impact-ok{background:#d9f4e6;color:#08784f}.driver small{display:block;margin-top:4px}.chart-legend{display:flex;gap:18px;justify-content:center;margin:5px 0 12px}.chart-legend span{display:flex;align-items:center;gap:5px}.legend{display:inline-block;width:12px;height:12px}.cost-chart{height:235px;border-left:1px solid #9aa9b8;border-bottom:1px solid #9aa9b8;display:flex;align-items:flex-end;justify-content:space-around;padding:10px 14px 0;background:linear-gradient(to top,#f5f8fb 1px,transparent 1px);background-size:100% 45px}.chart-group{width:18%;text-align:center}.chart-bars{height:190px;display:flex;align-items:flex-end;justify-content:center;gap:5px;position:relative}.chart-bar{display:inline-block;width:20px}.previous-bar{background:#c6cbd1}.current-bar{background:#267eb8}.increase-bar{background:#45a567}.line-dot{position:absolute;width:9px;height:9px;background:#e47b18;border-radius:50%;right:3px;border:2px solid white;box-shadow:0 0 0 1px #e47b18}.line-legend{height:3px;background:#e47b18}.chart-label{font-size:10px;font-weight:700;height:32px;padding-top:4px}.table-wrap{overflow:auto}table{border-collapse:collapse;width:100%}th{background:#eaf0f6;text-align:left}th,td{border:1px solid #d9e1ea;padding:8px;white-space:nowrap}.service-grid{display:grid;grid-template-columns:repeat(5,1fr);gap:8px}.svc-card{font-size:11px}.svc-title{display:flex;gap:7px;align-items:center}.svc-card ul{padding-left:17px}.svc-card li{margin:4px 0}.impact{display:inline-block;background:#ffe4dd;color:#9b271f;padding:4px 7px;border-radius:4px}.three{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin-top:12px}.root{font-family:'Segoe UI',Arial,sans-serif;font-size:13px}.root h2{font-family:Segoe UI,Arial}.root p{line-height:1.7;margin:0 0 12px;text-align:left}.recommendations{border:1px solid #78a784;padding:12px;margin-top:12px}.rec{display:inline-flex;vertical-align:top;flex-direction:column;width:19%;padding:8px;border-right:1px solid #dbe5dc}.rec span{margin-top:5px}.financial{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin-top:12px}.foot{padding:12px;color:#65778b}.executive-extra{margin-top:12px}.section-note{color:#60758c;font-size:11px}.cost-up{color:#b42318;font-weight:800}.cost-down{color:#08784f;font-weight:700}.cost-flat{color:#526b86}.compare{display:block;color:#66788a;font-size:9px;margin-top:3px}.executive-extra .value{font-family:'Segoe UI',Arial,sans-serif;font-weight:800}.panel h2,.label{letter-spacing:.35px}.daily-matrix th,.daily-matrix td{text-align:center;vertical-align:top}.daily-matrix .service-name{position:sticky;left:0;z-index:2;text-align:left;background:#eaf0f6;min-width:185px;font-weight:800}.daily-matrix thead th{position:sticky;top:0;z-index:3}.daily-matrix thead .service-name{z-index:4}.date-head{font-weight:800;color:#173a63}.daily-matrix .total-row th,.daily-matrix .total-row td{background:#dce8f3;font-weight:800}@media(max-width:950px){.cards,.service-grid,.three,.financial{grid-template-columns:1fr 1fr}.two{grid-template-columns:1fr}.rec{width:49%}}"""
 return f"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>AWS Cost Spike Executive RCA</title><style>{css}</style></head><body><div class="report"><div class="hero"><div><h1>AWS COST SPIKE – EXECUTIVE RCA REPORT</h1><p>What changed, why it happened, and the recommended actions.</p></div><div class="meta"><b>Report Generated</b><br>{generated:%d %b %Y, %I:%M %p UTC}<br>RCA ID: {rca_id}</div></div><div class="main">
 <div class="cards"><div class="card"><div class="label">EXECUTIVE SUMMARY</div><div class="value bad">{usd(impact)} ({pc(impact_pct)})</div><p>{esc(executive)}</p></div><div class="card"><div class="label">TOTAL IMPACT</div><div>Increase</div><div class="value good">{usd(impact)}</div><b>Projected Monthly Impact</b><div class="value good">~ {usd(projected_impact)}</div></div><div class="card"><div class="label">TIME WINDOW</div><b>{elapsed} Elapsed Days</b><p>{esc(d.get('current_start',''))} – {esc(d.get('current_end',''))}<br>vs<br>{esc(d.get('previous_start',''))} – {esc(d.get('previous_end',''))}</p></div><div class="card"><div class="label">ACCOUNTS & REGIONS</div><p>Accounts<br><b>1</b></p><p>Regions reviewed<br><b>{len(REGIONS)}</b></p><p>{esc(', '.join(REGIONS))}</p></div></div>
 <div class="two"><div class="panel"><h2>COST INCREASE OVERVIEW</h2><div>{bars}</div>{table([('service','Service'),('previous','Previous ($)'),('current','Current ($)'),('increase','Increase ($)'),('change','Increase (%)'),('share','% Contribution')],service_rows[:10])}</div><div class="panel"><h2>TOP 5 COST DRIVERS (X-FACTORS)</h2>{''.join(driver_cards)}</div></div>
 <div class="panel" style="margin-top:12px"><h2>DETAILED RCA BY SERVICE (SUMMARY)</h2><div class="service-grid">{''.join(detail_cards)}</div></div>
 <div class="three"><div class="panel root"><h2>ROOT CAUSE (EXECUTIVE SUMMARY)</h2>{root_html}<div class="root-meta"><b>Root Cause Category:</b> Usage / capacity increase<br><b>Confidence Level:</b> Evidence-based correlation</div></div><div class="panel"><h2>TIMELINE OF EVENTS</h2><ul>{timeline_html}</ul></div><div class="panel"><h2>ACTIONS</h2><h4>Immediate</h4><ul><li>Validate resource owners and business justification.</li><li>Review newly launched/high-cost resources.</li><li>Confirm Extended Support and usage growth.</li></ul><h4>Pending</h4><ul><li>Right-size, schedule, or remove unnecessary resources.</li><li>Implement budget and anomaly alerts.</li></ul></div></div>
 {premium_daily_section}
   <div class="recommendations"><h2>RECOMMENDATIONS (PREVENTIVE ACTIONS)</h2>{recs}</div>
 <div class="financial"><div class="card"><div class="label">FINANCIAL IMPACT</div><p>Daily impact<br><b>{usd(impact/elapsed)}</b></p><p>Projected Month-End Cost<br><b>{usd(projected)}</b></p><p>Projected Additional Impact<br><b>{usd(projected_impact)}</b></p></div><div class="card"><div class="label">KEY METRICS</div><p>Total increase<br><b>{usd(impact)}</b></p><p>Increase %<br><b>{pc(impact_pct)}</b></p><p>Services impacted<br><b>{len(positive)}</b></p></div><div class="card"><div class="label">OWNERSHIP & STATUS</div><p>Owner<br><b>Cloud Platform / FinOps Team</b></p><p>Status<br><b>RCA generated – validation required</b></p></div></div></div><div class="foot">Note: Resource-to-cost correlation is based on Cost Explorer, inventory, tags and CloudTrail evidence. Exact historical allocation may require CUR/Data Exports.</div></div></body></html>"""

def run(output_dir='.',skip_cloudtrail=False,start_date=None):
 started=time.time();s=session();ce=s.client('ce',region_name='us-east-1',config=CFG);today=datetime.now(timezone.utc).date()
 cs=datetime.strptime(start_date,'%Y-%m-%d').date() if start_date else today.replace(day=1)
 if cs>=today:raise ValueError('Start date must be before today')
 elapsed=max(1,(today-cs).days);ps=(cs-timedelta(days=1)).replace(day=1);pe=min(ps+timedelta(days=elapsed),cs)
 log('Collecting service billing, premium charges and daily service costs');services,breakdowns,e0=service_and_usage(ce,cs,today,ps,pe);current_total=sum(x['current'] for x in services);previous_total=sum(x['previous'] for x in services)
 premium_charges,e5=premium_charge_report(ce,cs,today);daily_top_services,e6=daily_top_service_report(ce,cs,today,ps,pe,int(os.getenv('DAILY_TOP_SERVICES','8')))
 project_errors=[];top_project={'project':'Not used','cost':0.0}
 cache,e1=cloudtrail_cache(s,skip_cloudtrail);r_current=today-timedelta(days=RESOURCE_DAYS);r_previous=today-timedelta(days=RESOURCE_DAYS*2);previous_resource={};current_resource={};e2=[]
 try:previous_resource=ec2_resource_cost(ce,r_previous,r_current);current_resource=ec2_resource_cost(ce,r_current,today)
 except Exception as exc:e2.append(f'EC2 resource cost unavailable: {exc}')
 ec2,e3=ec2_inventory(s,cache,previous_resource,current_resource,r_current);regional,eks_service=eks_usage_map(breakdowns);eks,e4=eks_inventory(s,cache,regional,cs,today,ps,pe)
 data={'services':services[:TOP_SERVICES],'breakdowns':breakdowns,'ec2':ec2,'eks':eks,'current_total':current_total,'previous_total':previous_total,'current_start':cs.isoformat(),'current_end':today.isoformat(),'previous_start':ps.isoformat(),'previous_end':pe.isoformat(),'elapsed_days':elapsed,'days_in_current_month':monthrange(today.year,today.month)[1],'projected_month_end':(current_total/elapsed*monthrange(today.year,today.month)[1] if elapsed else current_total),'top_project_name':top_project['project'],'top_project_cost':top_project['cost'],'resource_available':bool(previous_resource or current_resource),'premium_charges':premium_charges,'daily_top_services':daily_top_services,'errors':e0+project_errors+e1+e2+e3+e4+e5+e6}
 Path(output_dir).mkdir(parents=True,exist_ok=True);filename=f'aws_billing_executive_rca_{ACCOUNT_ID}_{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}.html';path=Path(output_dir)/filename;document=dashboard(data);path.write_text(document,encoding='utf-8');url=key=None
 if S3_BUCKET:
  key=f'{S3_PREFIX}/{today:%Y/%m/%d}/{filename}';s3=s.client('s3',config=CFG);s3.put_object(Bucket=S3_BUCKET,Key=key,Body=document.encode(),ContentType='text/html',ServerSideEncryption='AES256');url=s3.generate_presigned_url('get_object',Params={'Bucket':S3_BUCKET,'Key':key},ExpiresIn=PRESIGN_SECONDS)
 result={'report':str(path),'s3_key':key,'report_url':url,'runtime_seconds':round(time.time()-started,1)};log(f'Completed: {result}');return result

def lambda_handler(event,context):
 try:
  body=event.get('body',event) if isinstance(event,dict) else {};body=json.loads(body) if isinstance(body,str) else body;result=run(body.get('output_dir','/tmp'),bool(body.get('skip_cloudtrail',False)),body.get('start_date'));return {'statusCode':200,'headers':{'Content-Type':'application/json'},'body':json.dumps(result)}
 except Exception as exc:return {'statusCode':500,'headers':{'Content-Type':'application/json'},'body':json.dumps({'error':type(exc).__name__,'message':str(exc)})}

def main():
 p=argparse.ArgumentParser();p.add_argument('--output-dir',default='.');p.add_argument('--skip-cloudtrail',action='store_true');p.add_argument('--start-date',help='Report start date in YYYY-MM-DD format');a=p.parse_args()
 start_date=a.start_date or input('Enter report start date (YYYY-MM-DD), or press Enter for current month: ').strip() or None
 print(json.dumps(run(a.output_dir,a.skip_cloudtrail,start_date),indent=2))

if __name__=='__main__':main()
