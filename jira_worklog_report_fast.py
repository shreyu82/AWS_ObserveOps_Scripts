import argparse, calendar, os, sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, date
from collections import defaultdict
import requests
from dotenv import load_dotenv
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment
from openpyxl.worksheet.table import Table, TableStyleInfo

load_dotenv()
JQL='project in (NOCOP, NOCOPS, DEVOPS, "Total View Monitoring") ORDER BY created DESC'
AUTHOR='Shreyas Parikh'

def req(s,m,u,**kw):
 r=s.request(m,u,timeout=60,**kw)
 if not r.ok: raise RuntimeError(f'Jira API {r.status_code}: {r.text[:500]}')
 return r.json()

def daterange(a):
 if a.month and (a.from_date or a.to_date): raise ValueError('Use --month OR --from-date/--to-date')
 if bool(a.from_date)!=bool(a.to_date): raise ValueError('Both --from-date and --to-date are required')
 if a.month:
  d=datetime.strptime(a.month,'%Y-%m').date(); return d.replace(day=1),d.replace(day=calendar.monthrange(d.year,d.month)[1]),a.month
 if a.from_date:
  f=datetime.strptime(a.from_date,'%Y-%m-%d').date(); t=datetime.strptime(a.to_date,'%Y-%m-%d').date()
  if f>t: raise ValueError('--from-date cannot be after --to-date')
  return f,t,f'{f} to {t}'
 return None,None,'All dates'

def keys(s,base,jql):
 token=None; out=[]
 while True:
  body={'jql':jql,'fields':['key'],'maxResults':100}
  if token: body['nextPageToken']=token
  d=req(s,'POST',base+'/rest/api/3/search/jql',json=body)
  out += [x['key'] for x in d.get('issues',[]) if x.get('key')]
  token=d.get('nextPageToken')
  if not token: return out

def parse_dt(v):
 return datetime.fromisoformat(v.replace('Z','+00:00'))

def fetch(s,base,key,author,fd,td):
 out=[]; start=0
 # startedAfter/startedBefore reduce returned payload. Jira expects epoch milliseconds.
 params={'startAt':0,'maxResults':100}
 if fd: params['startedAfter']=int(datetime.combine(fd,datetime.min.time()).timestamp()*1000)
 if td: params['startedBefore']=int(datetime.combine(td,datetime.max.time()).timestamp()*1000)
 while True:
  params['startAt']=start
  d=req(s,'GET',f'{base}/rest/api/3/issue/{key}/worklog',params=params)
  logs=d.get('worklogs',[])
  for w in logs:
   au=w.get('author') or {}; wanted=author.casefold()
   vals={str(au.get(x,'')).casefold() for x in ('displayName','emailAddress','accountId')}
   if wanted not in vals: continue
   dt=parse_dt(w['started']); wd=dt.date()
   if fd and wd<fd or td and wd>td: continue
   url=f'{base}/browse/{key}?focusedWorklogId={w.get("id","")}'
   out.append([wd,dt.strftime('%A'),round(int(w.get('timeSpentSeconds') or 0)/3600,2),url])
  start += len(logs)
  if not logs or start>=int(d.get('total',0)): return out

def decorate(ws,headers,rows,name):
 for c,h in enumerate(headers,1):
  x=ws.cell(4,c,h); x.fill=PatternFill('solid',fgColor='203864'); x.font=Font(color='FFFFFF',bold=True); x.alignment=Alignment(horizontal='center')
 for r in rows: ws.append(r)
 if not rows: ws.append(['']*len(headers))
 tab=Table(displayName=name,ref=f'A4:{chr(64+len(headers))}{ws.max_row}')
 tab.tableStyleInfo=TableStyleInfo(name='TableStyleMedium2',showRowStripes=True)
 ws.add_table(tab); ws.freeze_panes='A5'

def excel(rows,path,label,author):
 wb=Workbook(); ws=wb.active; ws.title='Work Logs'; ws.sheet_view.showGridLines=False
 ws.merge_cells('A1:D1'); ws['A1']='Jira Work Log Report'; ws['A1'].font=Font(size=18,bold=True,color='17365D')
 ws.merge_cells('A2:D2'); ws['A2']=f'Author: {author} | Period: {label}'
 decorate(ws,['Work Log Date','Day','Work Log Hours','Remarks'],rows,'JiraWorklogs')
 for n in range(5,ws.max_row+1):
  ws.cell(n,1).number_format='yyyy-mm-dd'; ws.cell(n,3).number_format='0.00'; c=ws.cell(n,4)
  if c.value: c.hyperlink=c.value; c.style='Hyperlink'
 for col,w in {'A':18,'B':15,'C':20,'D':85}.items(): ws.column_dimensions[col].width=w
 sm=wb.create_sheet('Month Summary'); totals=defaultdict(float)
 for r in rows: totals[r[0].strftime('%Y-%m')]+=r[2]
 sr=[[m,round(h,2)] for m,h in sorted(totals.items(),reverse=True)]
 decorate(sm,['Month','Total Work Log Hours'],sr,'MonthSummary'); sm.column_dimensions['A'].width=18; sm.column_dimensions['B'].width=24
 wb.save(path)

def main():
 p=argparse.ArgumentParser(description='Fast chunked Jira worklog exporter')
 p.add_argument('--month'); p.add_argument('--from-date'); p.add_argument('--to-date')
 p.add_argument('--worklog-author',default=AUTHOR); p.add_argument('--output',default='Shreyas_Worklog_Report.xlsx')
 p.add_argument('--workers',type=int,default=10); p.add_argument('--chunk-size',type=int,default=100)
 a=p.parse_args()
 try: fd,td,label=daterange(a)
 except ValueError as e: p.error(str(e))
 base=os.getenv('JIRA_URL','').rstrip('/'); user=os.getenv('JIRA_USER'); token=os.getenv('JIRA_API_TOKEN')
 if not all((base,user,token)): p.error('Set JIRA_URL, JIRA_USER and JIRA_API_TOKEN in .env')
 s=requests.Session(); s.auth=(user,token); s.headers.update({'Accept':'application/json','Content-Type':'application/json'})
 ks=keys(s,base,JQL); rows=[]
 chunks=[ks[i:i+a.chunk_size] for i in range(0,len(ks),a.chunk_size)]
 print(f'Found {len(ks)} issues; processing {len(chunks)} chunks with {a.workers} workers')
 for ci,ch in enumerate(chunks,1):
  with ThreadPoolExecutor(max_workers=min(a.workers,len(ch))) as ex:
   fs={ex.submit(fetch,s,base,k,a.worklog_author,fd,td):k for k in ch}
   for f in as_completed(fs):
    try: rows.extend(f.result())
    except Exception as e: print(f'Warning {fs[f]}: {e}',file=sys.stderr)
  print(f'Completed chunk {ci}/{len(chunks)}')
 rows.sort(key=lambda x:x[0],reverse=True); excel(rows,a.output,label,a.worklog_author)
 print(f'Created {a.output} with {len(rows)} worklogs')
if __name__=='__main__': main()
