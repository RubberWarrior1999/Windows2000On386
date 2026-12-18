"""Read-only evidence extraction of the current MDAC migration operation."""
from pathlib import Path
import sys,json,hashlib,re,struct
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'nt4-386-audit'),str(R.parent/'xp486-cpuid/tools/python')]
from inspect_installed_boot import FAT16
import pefile,capstone
out=R/'reports'/sys.argv[1];fs=FAT16(R/'vm/windows2000-386-v19-sfc-control/windows2000-v19-sfc-control-2gb.img');report=[]
try:
 for name,e in fs.files.items():
  bn=name.rsplit('/',1)[-1]
  if bn in ('MDACXPAK.INF','ADVPACK.DLL','ODBCCONF.DLL','DASETUP.LOG') or ('.TMP/' in name and bn.endswith(('.INF','.CAB'))):
   b=fs.content(name);row={'path':name,'size':len(b),'sha256':hashlib.sha256(b).hexdigest()}
   if bn.endswith(('.LOG','.INF')):
    s=b.decode('utf-16' if b.startswith(b'\xff\xfe') else 'cp1252',errors='replace');s=re.sub(r'(?i)\b[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}\b','[REDACTED]',s)
    row['text']=s
   if bn in ('ADVPACK.DLL','ODBCCONF.DLL'):
    target=out/(hashlib.sha256(b).hexdigest()[:10]+'-'+bn.lower());target.write_bytes(b);row['binary']=str(target)
    pe=pefile.PE(data=b);row['exports']=[{'name':x.name.decode() if x.name else None,'rva':hex(x.address)} for x in pe.DIRECTORY_ENTRY_EXPORT.symbols]
   report.append(row)
finally:fs.close()
(out/'mdac-files.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
print(json.dumps([{k:v for k,v in r.items() if k not in ('text','exports')} for r in report],indent=2))
