"""Create an isolated boot control from closed v18: v19 kernel, original SFC."""
from pathlib import Path
import hashlib,json,shutil,uuid,sys
from datetime import datetime,timezone
from prepare_resumed_v19 import sparse_clone,verify_other_bytes,sha
from prepare_resumed_v18 import replace_existing

R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'nt4-386-audit'))
from inspect_installed_boot import FAT16
source=R/'vm/windows2000-386-v18/windows2000-v18-2gb.img'
target_dir=R/'vm/windows2000-386-v19-sfc-control'
target=target_dir/'windows2000-v19-sfc-control-2gb.img'
original_sfc=R/'reports/xp-vs-w2k-sfc-20261013T023640Z/w2k-WINNT.1_SYSTEM32_SFC.DLL'
replacements=[
 ('/WINNT.1/SYSTEM32/NTOSKRNL.EXE',R/'installer-v19/ntoskrnl.exe',R/'installer-v18/ntoskrnl.exe'),
 ('/WINNT.1/SYSTEM32/SFC.DLL',original_sfc,R/'installer-v18/sfc.dll'),
 ('/WINNT.1/SYSTEM32/DLLCACHE/SFC.DLL',original_sfc,R/'installer-v18/sfc.dll'),
 ('/WINNT.1/DRIVER~1/I386/SP4.CAB',R/'installer-v19/sp4-rebuild/rebuilt/SP4.CAB',R/'installer-v18/sp4-rebuild/rebuilt/SP4.CAB'),
]
assert source.is_file() and not target_dir.exists()
assert sha(source)=='f01a811cc3edcf54085bbdbe3761ba74e76a8bd690bc984485bf6b4d48cd511a'
assert shutil.disk_usage(R).free > 2_000_000_000
fs=FAT16(source)
try:
 for path,new,old in replacements:
  assert hashlib.sha256(fs.content(path)).hexdigest()==sha(old),(path,'source mismatch')
 preserved={path:hashlib.sha256(fs.content(path)).hexdigest() for path in fs.files if '/CATROOT/' in path or path.endswith(('/SETUPACT.LOG','/SETUPERR.LOG'))}
finally:fs.close()
target_dir.mkdir()
written=sparse_clone(source,target)
ranges=[];changes=[]
for path,new,old in replacements:
 rr,detail=replace_existing(target,path,new.read_bytes())
 ranges.extend(rr);changes.append(detail)
verify_other_bytes(source,target,ranges)
fs=FAT16(target)
try:
 for path,new,old in replacements:assert hashlib.sha256(fs.content(path)).hexdigest()==sha(new)
 for path,digest in preserved.items():assert hashlib.sha256(fs.content(path)).hexdigest()==digest,path
finally:fs.close()
assert sha(source)=='f01a811cc3edcf54085bbdbe3761ba74e76a8bd690bc984485bf6b4d48cd511a'
parent=R/'vm/windows2000-386-v19'
shutil.copytree(parent/'nvr',target_dir/'nvr')
shutil.copy2(parent/'boot-cd-386.img',target_dir/'boot-cd-386.img')
cfg=(parent/'86box.cfg').read_text().replace('windows2000-v19-2gb.img',target.name)
cfg='\n'.join(('uuid = '+str(uuid.uuid4())) if line.startswith('uuid = ') else line for line in cfg.splitlines())+'\n'
(target_dir/'86box.cfg').write_text(cfg)
report=dict(utc=datetime.now(timezone.utc).isoformat(),hypothesis='v19 SFC patch may affect Winlogon startup',control='same v19 kernel and SP4.CAB; original SFC.DLL',source=str(source),source_sha256=sha(source),target=str(target),target_sha256=sha(target),sparse_written_bytes=written,changes=changes,source_unchanged=True,unrelated_bytes_unchanged=True,catalogs_and_logs_preserved=True,guest_tested=False)
out=R/'reports/iteration19-sfc-control.json';out.write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
