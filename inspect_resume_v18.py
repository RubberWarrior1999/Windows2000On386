from pathlib import Path
import sys,json,hashlib
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'nt4-386-audit'))
from inspect_installed_boot import FAT16
f=FAT16(R/'vm/windows2000-386-v17/windows2000-v17-2gb.img')
out=[]
for name,e in f.files.items():
 if any(name.endswith('/'+s) for s in ['NTOSKRNL.EXE','NTKRNLMP.EXE','SFC.DLL','LSASRV.DLL','SYSSETUP.DLL','SP4.CAB','SETUPACT.LOG']):
  b=f.content(name);out.append(dict(path=name,bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),setup_finished=(b'GUI mode Setup has finished' in b) if name.endswith('SETUPACT.LOG') else None))
f.close()
(R/'reports/iteration18-resume-source-inspection.json').write_text(json.dumps(out,indent=2)+'\n')
print(json.dumps(out,indent=2))
