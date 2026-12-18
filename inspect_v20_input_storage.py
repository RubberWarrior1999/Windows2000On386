"""Read-only targeted mouse/storage configuration audit of the closed control disk."""
from pathlib import Path
import sys,json,datetime,hashlib,re
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'nt4-386-audit'))
from inspect_installed_boot import FAT16
from inspect_setup_registry import Hive
out=R/'reports'/('v20-input-storage-'+datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ'));out.mkdir()
disk=R/'vm/windows2000-386-v19-sfc-control/windows2000-v19-sfc-control-2gb.img'
fs=FAT16(disk)
safe={'Start','Type','Group','ErrorControl','ImagePath','DisplayName','Tag','Driver','Service','ClassGUID','HardwareID','CompatibleIDs','DeviceDesc','ConfigFlags','Problem','UpperFilters','LowerFilters','Port','Interrupt','IRQ','MouseDataQueueSize','KeyboardDataQueueSize','EnableWheelDetection','ConnectMultiplePorts','OverrideMouseType','OverrideMouseSubtype','Attributes'}
def values(h,key):
 try:return {k:v['value'] for k,v in h.values(h.key(key)).items() if k in safe}
 except (KeyError,StopIteration):return None
def walk(h,off,path,depth=0):
 yield path,off
 at=h.cell(off)
 if depth<8 and h.u32(at+0x14):
  for c in h.index(h.u32(at+0x1c)):yield from walk(h,c,path+'\\'+h.name(c),depth+1)
report={'utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'disk':str(disk),'read_only':True,'config':(disk.parent/'86box.cfg').read_text(),'hives':[]}
try:
 for path in ['/WINNT.1/SYSTEM32/CONFIG/SYSTEM','/WINNT.1/SYSTEM32/CONFIG/SYSTEM.ALT']:
  if path not in fs.files:continue
  raw=fs.content(path);h=Hive(raw);sel={k:v['value'] for k,v in h.values(h.key('Select')).items()};row={'path':path,'sha256':hashlib.sha256(raw).hexdigest(),'select':sel,'control_sets':{}}
  sets=sorted(set(int(v) for v in sel.values() if isinstance(v,int) and v))
  for n in sets:
   cs=f'ControlSet{n:03d}';services={}
   for svc in ['atapi','intelide','pciide','pciidex','disk','partmgr','fastfat','mountmgr','mouclass','inport','busmouse','sermouse','i8042prt','kbdclass','serial']:
    val=values(h,cs+'\\Services\\'+svc)
    if val is not None:
     services[svc]={'values':val,'parameters':values(h,cs+'\\Services\\'+svc+'\\Parameters')}
   devices=[]
   for branch in ['Enum','Control\\CriticalDeviceDatabase','Control\\Class\\{4D36E96F-E325-11CE-BFC1-08002BE10318}']:
    try:
     for name,off in walk(h,h.key(cs+'\\'+branch),branch):
      vals={k:v['value'] for k,v in h.values(off).items() if k in safe}
      text=name+' '+json.dumps(vals)
      if re.search(r'(?i)mouse|mouclass|inport|sermouse|i8042|PNP0F|PCIIDE|INTELIDE|ATAPI|CC_0101|VEN_8086.*DEV_70|VEN_8086.*DEV_71',text):devices.append({'key':name,'values':vals})
    except (KeyError,StopIteration):pass
   row['control_sets'][cs]={'services':services,'devices':devices}
  report['hives'].append(row)
 report['files']=[{'path':p,'size':e['size'],'sha256':hashlib.sha256(fs.content(p)).hexdigest()} for p,e in fs.files.items() if p.startswith('/WINNT.1/SYSTEM32/DRIVERS/') and re.search(r'(?i)(mou|inport|i8042|atapi|intelide|pciide)',p)]
 report['setupapi_mouse_tail']=[]
 if '/WINNT.1/SETUPAPI.LOG' in fs.files:
  data=fs.content('/WINNT.1/SETUPAPI.LOG');text=data.decode('utf-16' if data.startswith(b'\xff\xfe') else 'cp1252',errors='replace')
  lines=text.splitlines();ix=[i for i,s in enumerate(lines) if re.search(r'(?i)mouse|inport|sermouse|PNP0F|mouclass',s)]
  selected=set(j for i in ix[-35:] for j in range(max(0,i-2),min(len(lines),i+4)))
  report['setupapi_mouse_tail']=[re.sub(r'(?i)\b[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}\b','[REDACTED]',lines[i]) for i in sorted(selected)]
 for path in ['/BOOT.INI','/WINNT.1/INF/MSMOUSE.INF']:
  if path in fs.files:report[path]=fs.content(path).decode('cp1252',errors='replace')
finally:fs.close()
(out/'audit.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
print(json.dumps({'report':str(out/'audit.json'),'hives':report['hives'],'files':report['files'],'mouse_log':report['setupapi_mouse_tail']},indent=2))
