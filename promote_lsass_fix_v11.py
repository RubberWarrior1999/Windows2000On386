"""Install the verified v11 kernel and restore unmodified LSASS in stopped clone."""
from pathlib import Path
import sys,json,hashlib,subprocess
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'nt4-386-audit'))
from inspect_installed_boot import FAT16
sha=lambda b:hashlib.sha256(b).hexdigest()
src=(R/'vm/windows2000-386-lsass-diag').resolve();dst=(R/'vm/windows2000-386-v11').resolve()
assert src.parent==dst.parent==(R/'vm').resolve() and src.is_dir() and not dst.exists()
ps=subprocess.run(['powershell','-NoProfile','-Command',"Get-Process -Name 86Box -ErrorAction SilentlyContinue | Select-Object Id,Path; exit 0"],capture_output=True,text=True,check=True)
assert not ps.stdout.strip(),ps.stdout
kernel=(R/'installer-v11/ntoskrnl.exe').read_bytes()
for group in ['shim','cr4','cow','interlocked']:
 rows=json.loads((R/f'reports/iteration11-{group}-tests.json').read_text());assert len(rows)==2 and all(x['passed'] for x in rows)
 if group!='shim':assert next(x['kernel_sha256'] for x in rows if x['kernel']=='ntoskrnl.exe')==sha(kernel)
native=json.loads((R/'reports/iteration11-indirect-native-trap-tests.json').read_text());assert native['status']=='PASS' and native['kernel_sha256']==sha(kernel)
iso=R.parent/'Windows 2000 - 386 installer v11 experimental.iso';media=json.loads((R/'reports/iteration11-iso.json').read_text())
with iso.open('rb') as f:assert hashlib.file_digest(f,'sha256').hexdigest()==media['output_iso_sha256']
disk=src/'windows2000-lsass-diag.img';fs=FAT16(disk);ranges=[];changes=[]
diag=json.loads((R/'reports/lsass-diagnostic-preparation.json').read_text())
for path,payload,expected in [('/WINNT.1/SYSTEM32/NTOSKRNL.EXE',kernel,json.loads((R/'installer-v10/ntoskrnl.exe.manifest.json').read_text())['output_sha256']),('/WINNT.1/SYSTEM32/LSASS.EXE',(R/'reports/v10-wait-investigation-a/lsass.exe').read_bytes(),diag['diagnostic_sha256'])]:
 before=fs.content(path);assert sha(before)==expected;assert len(before)==len(payload)
 e=fs.files[path];cb=fs.spc*fs.bps
 for i,c in enumerate(fs.clusters(e['cluster'])):
  part=payload[i*cb:(i+1)*cb]
  if part:ranges.append((fs.dataat+(c-2)*cb,part))
 changes.append({'path':path,'before_sha256':sha(before),'after_sha256':sha(payload),'bytes':len(payload)})
fs.close()
with disk.open('r+b') as f:
 for at,b in ranges:f.seek(at);f.write(b)
fs=FAT16(disk)
for item in changes:assert sha(fs.content(item['path']))==item['after_sha256']
fs.close()
disk.rename(src/'windows2000-v11-2gb.img')
cfg=(src/'86box.cfg').read_text().replace('windows2000-lsass-diag.img','windows2000-v11-2gb.img').replace('installer v10 experimental.iso','installer v11 experimental.iso')
(src/'86box.cfg').write_text(cfg)
src.rename(dst)
report={'vm':str(dst),'original_v10_preserved':True,'changes':changes,'kernel_sha256':sha(kernel),'lsass_original_restored':True,'diagnostic_spin_points_removed':True,'boot_option':'/noguiboot on validation VM only; ISO boot unchanged','validation_pending':True}
(R/'reports/iteration11-vm.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
