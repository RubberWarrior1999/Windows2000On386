from pathlib import Path
import sys,json,io,subprocess,hashlib
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'xp486-cpuid/tools/python'),str(R.parent/'nt4-386-audit')]
import pycdlib
from inspect_installed_boot import FAT16
from inspect_setup_registry import Hive
W=R/'installer-v21';W.mkdir(exist_ok=True)
cd=pycdlib.PyCdlib();cd.open(str(R.parent/'Windows 2000 - 386 installer v20 experimental.iso'))
names=[]
for parent,dirs,files in cd.walk(iso_path='/I386'):
 if parent=='/I386':names=files
print('Relevant ISO entries:',[s for s in names if any(t in s for t in ['HIVESYS','MSHDC','INPORT','PCIIDE','INTELIDE','TXTSETUP','DOSNET'])])
for name in names:
 if any(name.startswith(t) for t in ['HIVESYS.','MSHDC.','INPORT.','PCIIDE.','INTELIDE.','TXTSETUP.','DOSNET.']):
  buf=io.BytesIO();cd.get_file_from_iso_fp(buf,iso_path='/I386/'+name);(W/name).write_bytes(buf.getvalue())
  if name.endswith('_'):
   target=W/'expanded';target.mkdir(exist_ok=True)
   subprocess.run(['C:/Windows/System32/expand.exe','-r',str(W/name),str(target)],check=True,capture_output=True)
cd.close()
inv=json.loads((R/'reports/driver-audit-20261010T0940/inventory.json').read_text())
for m in inv['modules']:
 if m.get('name','').lower() in ['pciide.sys','intelide.sys','inport.sys','busmouse.sys']:
  print(json.dumps({k:v for k,v in m.items() if k not in ['sites']},indent=2)[:4500])
fs=FAT16(R/'vm/windows2000-386-v19-sfc-control/windows2000-v19-sfc-control-2gb.img')
for p in ['/WINNT.1/INF/MSHDC.INF','/WINNT.1/INF/MSMOUSE.INF']:
 (W/('installed-'+Path(p).name)).write_bytes(fs.content(p))
h=Hive(fs.content('/WINNT.1/SYSTEM32/CONFIG/SYSTEM'))
for p in ['ControlSet001\\Control\\ServiceGroupOrder','ControlSet001\\Control\\GroupOrderList']:
 vals=h.values(h.key(p));print(p,json.dumps({k:v for k,v in vals.items() if k in ['List','System Bus Extender','Pointer Port']}))
fs.close()
