"""Read-only FAT16 installation-log/catalog snapshot for the scheduled watch."""
from pathlib import Path
import sys,json,hashlib,re,datetime
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'nt4-386-audit'))
from inspect_installed_boot import FAT16
utc=datetime.datetime.now(datetime.timezone.utc)
iteration=int(sys.argv[1]) if len(sys.argv)>1 else 13
assert iteration in (13,14,15,16,17)
out=R/'reports'/(f'v{iteration}-watch-'+utc.strftime('%Y%m%dT%H%M%SZ'))
out.mkdir(exist_ok=False)
history=R/f'reports/v{iteration}-scheduled-watch.jsonl'
def last_disk_snapshot(path):
 if path.exists():
  for line in reversed(path.read_text().splitlines()):
   row=json.loads(line)
   if row.get('snapshot') and Path(row['snapshot']).exists():return row
 return None
previous=last_disk_snapshot(history)
if not previous and iteration==14:
 previous=json.loads((R/'reports/v13-scheduled-watch.jsonl').read_text().splitlines()[-1])
if not previous and iteration==15:
 previous=json.loads((R/'reports/v14-scheduled-watch.jsonl').read_text().splitlines()[-1])
if not previous and iteration==16:
 previous=json.loads((R/'reports/v15-scheduled-watch.jsonl').read_text().splitlines()[-1])
if not previous and iteration==17:
 previous=last_disk_snapshot(R/'reports/v16-scheduled-watch.jsonl')
if previous:
 old=json.loads(Path(previous['snapshot']).read_text())
 oldlogs=old['logs'];oldcat=old['catalogs']
else:
 oldlogs=json.loads((R/'reports/v13-wait-followup-b/gui-diagnosis.json').read_text())['logs']
 oldcat=json.loads((R/'reports/v13-catalog-followup/report.json').read_text())
 oldcat={x['path']:x['after'] for x in oldcat['disk_changes']}
f=FAT16(R/f'vm/windows2000-386-v{iteration}/windows2000-v{iteration}-2gb.img')
logs={};cats={}
try:
 for name,e in f.files.items():
  if '/CATROOT/' in name:
   b=f.content(name);cats[name]={'size':len(b),'sha256':hashlib.sha256(b).hexdigest()}
  elif name.startswith('/WINNT.1/') and name.endswith('.LOG') and any(x in name for x in ['SETUP','DEBUG','WBEM']):
   b=f.content(name);s=b.decode('utf-16' if b.startswith(b'\xff\xfe') else 'cp1252',errors='replace')
   s=re.sub(r'(?i)\b[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}\b','[REDACTED]',s)
   s=re.sub(r'(?im)^.*(?:ProductKey|Product Key|ProductID|Product ID).*$', '[REDACTED]',s)
   logs[name]={'size':len(b),'sha256':hashlib.sha256(b).hexdigest(),'tail':s.splitlines()[-25:]}
finally:f.close()
changedlogs=[dict(path=q,before=oldlogs.get(q),after=x) for q,x in logs.items() if oldlogs.get(q,{}).get('sha256')!=x['sha256']]
changedcat=[dict(path=q,before=oldcat.get(q),after=x) for q,x in cats.items() if q in oldcat and oldcat[q]!=x]
report=dict(utc=utc.isoformat(),logs=logs,catalogs=cats,changed_logs=changedlogs,changed_catalogs=changedcat,read_only=True,live_snapshot_nonatomic=True)
(out/'disk.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(dict(snapshot=str(out/'disk.json'),utc=report['utc'],changed_logs=changedlogs,changed_catalogs=changedcat),indent=2))
