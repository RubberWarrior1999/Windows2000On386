"""Promote the stopped v12 VM to v13, with exact file and byte-range backups."""
from pathlib import Path
import sys,json,hashlib,struct,subprocess,shutil
R=Path(__file__).resolve().parent;sys.path.insert(0,str(R.parent/'nt4-386-audit'))
from inspect_installed_boot import FAT16
from inspect_setup_registry import Hive
src=(R/'vm/windows2000-386-v12').resolve();dst=(R/'vm/windows2000-386-v13').resolve()
assert src.parent==dst.parent==(R/'vm').resolve() and src.name=='windows2000-386-v12' and dst.name=='windows2000-386-v13'
assert src.is_dir() and not dst.exists()
# Only the known paused v11 instance may remain open; never patch an active disk.
ps=subprocess.run(['powershell','-NoProfile','-Command',"Get-Process -Name 86Box -ErrorAction SilentlyContinue | ForEach-Object { $_.Id }; exit 0"],capture_output=True,text=True,check=True)
ids={int(v) for v in ps.stdout.split()};assert ids<={4756},ids
O=R/'reports/v13-offline-update';O.mkdir(exist_ok=False)
sha=lambda b:hashlib.sha256(b).hexdigest()
report=json.loads((R/'reports/iteration13-iso.json').read_text())
with Path(report['output_iso']).open('rb') as f:assert hashlib.file_digest(f,'sha256').hexdigest()==report['output_iso_sha256']
payload=(R/'installer-v13/lsasrv.dll').read_bytes();assert sha(payload)==report['lsasrv_sha256']
original=(R/'reports/lsass-lfh-selection/lsasrv.dll').read_bytes()
disk=src/'windows2000-v12-2gb.img';fs=FAT16(disk);writes=[];changes=[]
for name in fs.files:
 if name.startswith('/WINNT.1/') and name.endswith('/LSASRV.DLL'):
  before=fs.content(name);assert before==original and len(before)==len(payload)
  writes.append((name,before,payload));changes.append({'path':name,'before_sha256':sha(before),'after_sha256':sha(payload),'reason':'Hardware-CX8 gate for LFH opt-in'})
assert any(n=='/WINNT.1/SYSTEM32/LSASRV.DLL' for n,b,p in writes)
for name in ['/WINNT.1/SYSTEM32/CONFIG/SYSTEM','/WINNT.1/SYSTEM32/CONFIG/SYSTEM.ALT','/WINNT.1/SYSTEM32/CONFIG/SYSTEM.SAV']:
 before=fs.content(name);assert struct.unpack_from('<I',before,4)==struct.unpack_from('<I',before,8),'Dirty hive requires recovery first'
 h=Hive(before);after=bytearray(before);edits=[]
 for control in ['ControlSet001','ControlSet002']:
  try:v=h.values(h.key(control+'\\Control\\Lsa'))['UseLowFragHeap']
  except (StopIteration,KeyError):continue
  assert v['type']==4 and v['length']==4 and v['value']==0
  offset=int(v['data_offset'],16);assert offset>=4096;struct.pack_into('<I',after,offset,1)
  edits.append({'key':control+'\\Control\\Lsa\\UseLowFragHeap','before':0,'after':1})
 assert edits and after[:4096]==before[:4096]
 writes.append((name,before,bytes(after)));changes.append({'path':name,'before_sha256':sha(before),'after_sha256':sha(after),'registry_edits':edits})
kernel=fs.content('/WINNT.1/SYSTEM32/NTOSKRNL.EXE');assert kernel==(R/'installer-v11/ntoskrnl.exe').read_bytes()
assert fs.content('/WINNT.1/SYSTEM32/LSASS.EXE')==(R/'reports/v10-wait-investigation-a/lsass.exe').read_bytes()
ranges=[];cb=fs.spc*fs.bps
for k,(name,before,after) in enumerate(writes):
 (O/f'{k}-{name.rsplit("/",1)[-1]}.before').write_bytes(before)
 for i,c in enumerate(fs.clusters(fs.files[name]['cluster'])):
  new=after[i*cb:(i+1)*cb];old=before[i*cb:(i+1)*cb]
  if new!=old:ranges.append((fs.dataat+(c-2)*cb,old,new))
fs.close()
# Save exact preimages before any disk mutation, permitting byte-exact rollback.
manifest=[]
for k,(offset,old,new) in enumerate(ranges):
 f=f'range-{k}.before';(O/f).write_bytes(old);manifest.append({'disk_offset':offset,'length':len(old),'backup':f,'before_sha256':sha(old),'after_sha256':sha(new)})
(O/'ranges.json').write_text(json.dumps(manifest,indent=2)+'\n')
shutil.copy2(src/'86box.cfg',O/'86box.cfg.before')
with disk.open('r+b') as f:
 for offset,old,new in ranges:
  f.seek(offset);assert f.read(len(old))==old;f.seek(offset);f.write(new)
fs=FAT16(disk)
for name,before,after in writes:assert fs.content(name)==after
assert fs.content('/WINNT.1/SYSTEM32/NTOSKRNL.EXE')==kernel;fs.close()
cfg=(src/'86box.cfg').read_text().replace('windows2000-v12-2gb.img','windows2000-v13-2gb.img').replace('installer v12 experimental.iso','installer v13 experimental.iso')
assert 'installer v13 experimental.iso' in cfg
(src/'86box.cfg').write_text(cfg)
renamed=disk.with_name('windows2000-v13-2gb.img');assert renamed.parent==src and not renamed.exists();disk.rename(renamed)
src.rename(dst)
out={'vm':str(dst),'promoted_from':str(src),'backup_directory':str(O),'changes':changes,'kernel_unchanged':True,'lsass_exe_unchanged':True,'registry_opt_in':1,'expected_on_386':'No CX8 -> do not request LFH despite registry opt-in','iso':report['output_iso'],'iso_sha256':report['output_iso_sha256'],'validation_pending':True,'installation_complete':False,'original_v11_vm_preserved':True}
(R/'reports/iteration13-vm.json').write_text(json.dumps(out,indent=2)+'\n');print(json.dumps(out,indent=2))
