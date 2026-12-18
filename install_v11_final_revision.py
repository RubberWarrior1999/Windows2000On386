"""Update only the stopped validation VM kernel to the final CX8 write-cycle fix."""
from pathlib import Path
import sys,json,hashlib,subprocess
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'nt4-386-audit'))
from inspect_installed_boot import FAT16
sha=lambda b:hashlib.sha256(b).hexdigest()
ps=subprocess.run(['powershell','-NoProfile','-Command',"Get-Process -Name 86Box -ErrorAction SilentlyContinue | Select-Object Id,Path; exit 0"],capture_output=True,text=True,check=True)
assert not ps.stdout.strip(),ps.stdout
payload=(R/'installer-v11/ntoskrnl.exe').read_bytes()
for group in ['shim','cr4','cow','interlocked']:
 tests=json.loads((R/f'reports/iteration11-{group}-tests.json').read_text())
 assert len(tests)==2 and all(t['passed'] for t in tests)
 assert next(t['kernel_sha256'] for t in tests if t['kernel']=='ntoskrnl.exe')==sha(payload)
t=json.loads((R/'reports/iteration11-indirect-native-trap-tests.json').read_text());assert t['status']=='PASS' and t['kernel_sha256']==sha(payload)
disk=R/'vm/windows2000-386-v11/windows2000-v11-2gb.img';fs=FAT16(disk);path='/WINNT.1/SYSTEM32/NTOSKRNL.EXE'
before=fs.content(path);assert before==(R/'installer-v11-before-writeback/ntoskrnl.exe').read_bytes();assert len(before)==len(payload)
assert fs.content('/WINNT.1/SYSTEM32/LSASS.EXE')==(R/'reports/v10-wait-investigation-a/lsass.exe').read_bytes()
e=fs.files[path];cb=fs.spc*fs.bps;ranges=[]
for i,c in enumerate(fs.clusters(e['cluster'])):
 part=payload[i*cb:(i+1)*cb]
 if part:ranges.append((fs.dataat+(c-2)*cb,part))
fs.close()
with disk.open('r+b') as f:
 for at,b in ranges:f.seek(at);f.write(b)
fs=FAT16(disk);assert fs.content(path)==payload;fs.close()
p=R/'reports/iteration11-vm.json';report=json.loads(p.read_text());report.update(kernel_sha256=sha(payload),final_revision_write_cycle=True,validation_pending=True);report['changes'][0]['after_sha256']=sha(payload);p.write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
