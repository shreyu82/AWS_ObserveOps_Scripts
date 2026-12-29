#!/usr/bin/env python3
import argparse,csv,html,math,sys
from datetime import datetime,timedelta,timezone
from decimal import Decimal
import boto3
from botocore.exceptions import BotoCoreError,ClientError,ProfileNotFound
GIB=Decimal(1024**3)

def dt(v):
 v=v.replace('Z','+00:00'); x=datetime.fromisoformat(v); return (x.replace(tzinfo=timezone.utc) if x.tzinfo is None else x).astimezone(timezone.utc)
def args():
 p=argparse.ArgumentParser(description='Multi-region CloudWatch Logs ingestion and cost report')
 p.add_argument('--regions',nargs='+',required=True); p.add_argument('--profile')
 g=p.add_mutually_exclusive_group(); g.add_argument('--days',type=int,default=30); g.add_argument('--start',type=dt)
 p.add_argument('--end',type=dt); p.add_argument('--standard-rate',type=Decimal,required=True); p.add_argument('--ia-rate',type=Decimal,required=True); p.add_argument('--delivery-rate',type=Decimal)
 p.add_argument('--region-rates',help='region=standard:ia:delivery,...'); p.add_argument('--prefix'); p.add_argument('--include-zero',action='store_true')
 p.add_argument('--storage-rate',type=Decimal,default=Decimal('0'),help='Storage price in USD/GiB-month; default 0')
 p.add_argument('--query-scanned-gib',type=Decimal,default=Decimal('0'),help='Total Logs Insights data scanned in GiB; default 0')
 p.add_argument('--query-rate',type=Decimal,default=Decimal('0'),help='Logs Insights query price in USD/GiB scanned; default 0')
 p.add_argument('--output',default='cloudwatch_logs_ingestion_cost.csv'); p.add_argument('--html-output',default='cloudwatch_logs_ingestion_cost.html'); return p.parse_args()
def regional_rates(s):
 out={}
 if not s:return out
 for item in s.split(','):
  region,vals=item.split('=',1); v=[Decimal(x) for x in vals.split(':')]
  if len(v) not in (2,3):raise SystemExit('Invalid --region-rates. Use region=standard:ia:delivery')
  out[region]={'STANDARD':v[0],'INFREQUENT_ACCESS':v[1],'DELIVERY':v[2] if len(v)==3 else v[0]}
 return out
def groups(client,prefix):
 kw={'logGroupNamePrefix':prefix} if prefix else {}; out=[]
 for page in client.get_paginator('describe_log_groups').paginate(**kw):
  for g in page.get('logGroups',[]):out.append({'name':g['logGroupName'],'class':g.get('logGroupClass','STANDARD'),'stored':int(g.get('storedBytes',0)),'retention':g.get('retentionInDays') or 'Never expire'})
 return out
def period(start,end):return max(60,int(math.ceil(math.ceil((end-start).total_seconds()/1440)/60)*60))
def incoming(cw,gs,start,end):
 per=period(start,end); totals={g['name']:0 for g in gs}
 for off in range(0,len(gs),500):
  batch=gs[off:off+500]; names={}; q=[]
  for i,g in enumerate(batch):
   mid=f'm{i}'; names[mid]=g['name']; q.append({'Id':mid,'MetricStat':{'Metric':{'Namespace':'AWS/Logs','MetricName':'IncomingBytes','Dimensions':[{'Name':'LogGroupName','Value':g['name']}]},'Period':per,'Stat':'Sum','Unit':'Bytes'},'ReturnData':True})
  token=None
  while True:
   req={'MetricDataQueries':q,'StartTime':start,'EndTime':end,'ScanBy':'TimestampAscending'}
   if token:req['NextToken']=token
   res=cw.get_metric_data(**req)
   for x in res.get('MetricDataResults',[]):totals[names[x['Id']]]+=sum(x.get('Values',[]))
   token=res.get('NextToken')
   if not token:break
 return {k:int(round(v)) for k,v in totals.items()},per
def rate(region,cls,a,rr):
 cls=(cls or 'STANDARD').upper()
 if region in rr:return rr[region].get(cls,rr[region]['STANDARD'])
 return a.ia_rate if cls=='INFREQUENT_ACCESS' else (a.delivery_rate if cls=='DELIVERY' and a.delivery_rate is not None else a.standard_rate)
def human(n):
 x=float(n)
 for u in ['B','KiB','MiB','GiB','TiB','PiB']:
  if x<1024 or u=='PiB':return f'{x:,.2f} {u}'
  x/=1024
def write_csv(path,rows):
 f=['region','log_group','log_class','retention_days','ingested_bytes','ingested_gib','rate_usd_per_gib','estimated_ingestion_cost_usd','stored_bytes_current','stored_gib_current','estimated_storage_cost_usd']
 with open(path,'w',newline='',encoding='utf-8-sig') as h:
  w=csv.DictWriter(h,fieldnames=f);w.writeheader()
  for r in rows:
   x=dict(r)
   for k in ['ingested_gib','rate_usd_per_gib','estimated_ingestion_cost_usd','stored_gib_current','estimated_storage_cost_usd']:x[k]=f'{x[k]:.6f}'
   w.writerow(x)
def write_html(path,a,start,end,per,found,rows,errors):
 esc=html.escape; tb=sum(r['ingested_bytes'] for r in rows); ic=sum((r['estimated_ingestion_cost_usd'] for r in rows),Decimal(0)); sc=sum((r['estimated_storage_cost_usd'] for r in rows),Decimal(0)); qc=a.query_scanned_gib*a.query_rate; tc=ic+sc+qc
 summaries=[]
 for region in a.regions:
  z=[r for r in rows if r['region']==region]; b=sum(r['ingested_bytes'] for r in z); icr=sum((r['estimated_ingestion_cost_usd'] for r in z),Decimal(0)); scr=sum((r['estimated_storage_cost_usd'] for r in z),Decimal(0)); c=icr+scr; summaries.append(f'<tr><td>{esc(region)}</td><td class="n">{found.get(region,0)}</td><td class="n">{human(b)}</td><td class="n green">${c:,.6f}</td></tr>')
 details=[]
 for r in rows:details.append(f'<tr><td><span>{esc(r["region"])}</span></td><td>{esc(r["log_group"])}</td><td>{esc(r["log_class"])}</td><td>{r["retention_days"]}</td><td class="n">{human(r["ingested_bytes"])}</td><td class="n">{r["ingested_gib"]:,.6f}</td><td class="n">${r["rate_usd_per_gib"]:,.4f}</td><td class="n green">${r["estimated_ingestion_cost_usd"]:,.6f}</td><td class="n">{human(r["stored_bytes_current"])}</td><td class="n green">${r["estimated_storage_cost_usd"]:,.6f}</td></tr>')
 err=''.join(f'<li><b>{esc(k)}</b>: {esc(v)}</li>' for k,v in errors.items())
 doc=f'''<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>CloudWatch Logs Report</title><style>
:root{{color-scheme:dark;font-family:Segoe UI,Arial;--bg:#07111f;--p:#0d1b2a;--p2:#132840;--line:#223c58;--text:#e8f0fa;--muted:#91a4ba;--cyan:#35c2ff;--green:#39d98a}}*{{box-sizing:border-box}}body{{margin:0;padding:28px;background:linear-gradient(145deg,#06101d,#0b1728);color:var(--text)}}main{{max-width:1600px;margin:auto}}h1{{margin:0 0 7px}}h2{{margin-top:28px}}.sub,.note{{color:var(--muted)}}.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px;margin:24px 0}}.card,.wrap{{background:var(--p);border:1px solid var(--line);border-radius:14px;box-shadow:0 10px 25px #0005}}.card{{padding:18px}}.label{{font-size:12px;color:var(--muted);text-transform:uppercase}}.value{{font-size:25px;font-weight:750;margin-top:8px;color:var(--cyan)}}.wrap{{overflow:auto}}table{{border-collapse:collapse;width:100%;min-width:950px}}th,td{{padding:12px 14px;border-bottom:1px solid #1a3047;white-space:nowrap}}th{{background:var(--p2);color:#bcd0e5;text-align:left;font-size:12px;text-transform:uppercase}}tr:hover{{background:#11263b}}.n{{text-align:right}}.green{{color:var(--green);font-weight:650}}span{{background:#123c55;color:#80dcff;border:1px solid #245979;border-radius:20px;padding:3px 8px}}.errors{{color:#ffc7cf;background:#301b20;padding:12px 20px;border-radius:12px}}.note{{font-size:13px;line-height:1.6}}</style></head><body><main><h1>CloudWatch Logs ingestion and cost</h1><div class="sub">Multi-Region report | {start.isoformat()} to {end.isoformat()} UTC</div><div class="cards"><div class="card"><div class="label">Total ingestion</div><div class="value">{human(tb)}</div><small>{Decimal(tb)/GIB:,.6f} GiB</small></div><div class="card"><div class="label">Ingestion cost</div><div class="value green">${ic:,.6f}</div></div><div class="card"><div class="label">Storage cost</div><div class="value green">${sc:,.6f}</div><small>Current stored GiB x monthly rate</small></div><div class="card"><div class="label">Query cost</div><div class="value green">${qc:,.6f}</div><small>{a.query_scanned_gib:,.6f} GiB scanned</small></div><div class="card"><div class="label">Total estimated cost</div><div class="value green">${tc:,.6f}</div><small>Ingestion + storage + queries</small></div><div class="card"><div class="label">Regions</div><div class="value">{len(a.regions)}</div></div><div class="card"><div class="label">Groups represented</div><div class="value">{len(rows)}</div><small>{sum(found.values())} discovered</small></div></div><h2>Regional summary</h2><div class="wrap"><table><thead><tr><th>Region</th><th>Groups discovered</th><th>Ingestion</th><th>Estimated cost</th></tr></thead><tbody>{''.join(summaries)}</tbody></table></div><h2>Log group details</h2><div class="wrap"><table><thead><tr><th>Region</th><th>Log group</th><th>Class</th><th>Retention</th><th>Ingestion</th><th>GiB</th><th>Rate/GiB</th><th>Ingestion cost</th><th>Stored</th><th>Storage cost</th></tr></thead><tbody>{''.join(details) or '<tr><td colspan="10">No data found</td></tr>'}</tbody></table></div>{f'<div class="errors"><h2>Region errors</h2><ul>{err}</ul></div>' if err else ''}<p class="note">Metric period: {per} seconds. Storage estimate uses current stored bytes multiplied by the configured monthly storage rate and is not a historical average. Query cost uses the supplied scanned GiB. Estimates exclude free tier, tiered or vended pricing, credits, taxes, and discounts.</p></main></body></html>'''
 with open(path,'w',encoding='utf-8') as h:h.write(doc)
def main():
 a=args(); rr=regional_rates(a.region_rates); now=datetime.now(timezone.utc); end=a.end or now; start=a.start or end-timedelta(days=a.days)
 if start>=end:raise SystemExit('Start must be before end')
 try:s=boto3.Session(profile_name=a.profile)
 except ProfileNotFound as e:print(e,file=sys.stderr);return 2
 rows=[];found={};errors={};per=period(start,end)
 for region in dict.fromkeys(a.regions):
  print(f'Scanning {region}...')
  try:
   gs=groups(s.client('logs',region_name=region),a.prefix);found[region]=len(gs);inc,per=incoming(s.client('cloudwatch',region_name=region),gs,start,end)
   for g in gs:
    b=inc[g['name']]
    if not b and not a.include_zero:continue
    gb=Decimal(b)/GIB;r=rate(region,g['class'],a,rr);rows.append({'region':region,'log_group':g['name'],'log_class':g['class'],'retention_days':g['retention'],'ingested_bytes':b,'ingested_gib':gb,'rate_usd_per_gib':r,'estimated_ingestion_cost_usd':gb*r,'stored_bytes_current':g['stored'],'stored_gib_current':Decimal(g['stored'])/GIB,'estimated_storage_cost_usd':(Decimal(g['stored'])/GIB)*a.storage_rate})
  except (BotoCoreError,ClientError) as e:found[region]=0;errors[region]=str(e);print(f'Warning: {region}: {e}',file=sys.stderr)
 rows.sort(key=lambda x:x['ingested_bytes'],reverse=True);write_csv(a.output,rows);write_html(a.html_output,a,start,end,per,found,rows,errors)
 tb=sum(r['ingested_bytes'] for r in rows);ic=sum((r['estimated_ingestion_cost_usd'] for r in rows),Decimal(0));sc=sum((r['estimated_storage_cost_usd'] for r in rows),Decimal(0));qc=a.query_scanned_gib*a.query_rate;tc=ic+sc+qc;print(f'\nTOTAL INGESTION: {human(tb)} | {Decimal(tb)/GIB:,.6f} GiB\nINGESTION COST: ${ic:,.6f} USD\nSTORAGE COST: ${sc:,.6f} USD\nQUERY COST: ${qc:,.6f} USD\nTOTAL ESTIMATED COST: ${tc:,.6f} USD\nCSV: {a.output}\nHTML: {a.html_output}')
 return 1 if errors else 0
if __name__=='__main__':raise SystemExit(main())
