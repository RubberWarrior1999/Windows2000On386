"""Match every current installed PE driver to preserved audit bytes, read-only."""
from pathlib import Path
import sys,json,hashlib,datetime
R=Path(__file__).resolve().parent
N=int(next((x.split('=')[1] for x in sys.argv if x.startswith('--iteration=')),'18'))
sys.path[:0]=[str(R.parent/'nt4-386-audit'),str(R.parent/'nt4-386-audit/tools/python'),str(R.parent/'xp486-cpuid/tools/python')]
from inspect_installed_boot import FAT16
import pefile
inv=json.loads((R/'reports/driver-audit-20261010T0940/inventory.json').read_text())['modules']
inv+=json.loads((R/'reports/iteration18-inventory-additions.json').read_text())
known={m['sha256']:m for m in inv};rows=[];missing=[];legacy=[]
for m in inv:
 assert hashlib.sha256(Path(m['binary']).read_bytes()).hexdigest()==m['sha256'],m['binary']
source_disk=(R/'vm/windows2000-386-v18/windows2000-v18-2gb.img') if N>=19 else (R/'vm/windows2000-386-v17/windows2000-v17-2gb.img')
f=FAT16(source_disk)
try:
 for path in f.files:
  if not path.startswith('/WINNT.1/') or not path.endswith(('.SYS','.DRV','.DLL')):continue
  raw=f.content(path)
  try:p=pefile.PE(data=raw,fast_load=True)
  except pefile.PEFormatError:
   if path.endswith('.SYS'):legacy.append(dict(path=path,sha256=hashlib.sha256(raw).hexdigest(),bytes=len(raw)))
   continue
  if p.FILE_HEADER.Machine!=0x14c or p.OPTIONAL_HEADER.Magic!=0x10b:continue
  if not (p.OPTIONAL_HEADER.Subsystem==1 or '/SYSTEM32/DRIVERS/' in path):continue
  sha=hashlib.sha256(raw).hexdigest();m=known.get(sha)
  row=dict(path=path,sha256=sha,size=len(raw),audit_binary=m['binary'] if m else None)
  (rows if m else missing).append(row)
finally:f.close()
report=dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),source=str(source_disk)+' FAT16 rb',preserved_audit_images_verified=len(inv),inventory_additions='reports/iteration18-inventory-additions.json',pe_driver_files=len(rows)+len(missing),installed_sys_pe=sum(r['path'].endswith('.SYS') for r in rows+missing),verified=rows,missing=missing,legacy_sys=legacy,all_installed_pe_drivers_accounted=not missing)
(R/f'reports/iteration{N}-current-driver-accounting.json').write_text(json.dumps(report,indent=2))
print(json.dumps({k:v for k,v in report.items() if k not in ['verified','legacy_sys']},indent=2))
assert not missing,'New installed image needs audit before applying v16'
