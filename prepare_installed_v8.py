"""Clone stopped installed v7 and replace only its kernel; preserve first-phase setup."""
from pathlib import Path
import sys,shutil,hashlib,json,uuid,subprocess
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'nt4-386-audit'))
from inspect_installed_boot import FAT16
from prepare_iteration1_vm import replace_fat_file
sha=lambda b:hashlib.sha256(b).hexdigest()
old=R/'vm/windows2000-386-v7';vm=R/'vm/windows2000-386-v8'
resume_copy='--resume-copy' in sys.argv
resume='--resume-empty' in sys.argv or resume_copy
if resume:
 assert vm.is_dir() and not (vm/'86box.cfg').exists()
 assert {x.name for x in vm.iterdir()}==({'nvr','boot-cd-386.img','windows2000-v8-2gb.img'} if resume_copy else {'nvr','boot-cd-386.img'})
 assert (vm/'boot-cd-386.img').read_bytes()==(old/'boot-cd-386.img').read_bytes()
else:assert not vm.exists()
processes=subprocess.run(['powershell','-NoProfile','-Command',"Get-CimInstance Win32_Process -Filter \"Name='86Box.exe'\" | ForEach-Object { $_.ExecutablePath; $_.CommandLine }"],check=True,capture_output=True,text=True).stdout
assert str(R/'emulator52/86Box.exe').lower() not in processes.lower()
assert 'windows2000-386-v7' not in processes.lower() and 'windows2000-386-v8' not in processes.lower()
iso=R.parent/'Windows 2000 - 386 installer v8 experimental.iso'
media=json.loads((R/'reports/iteration8-iso.json').read_text())
with iso.open('rb') as f:assert hashlib.file_digest(f,'sha256').hexdigest()==media['output_iso_sha256']
test=json.loads((R/'reports/iteration8-shim-tests.json').read_text());assert all(t['passed'] for t in test)
payload=(R/'installer-v8/ntoskrnl.exe').read_bytes()
assert sha(payload)==next(t['kernel_sha256'] for t in test if t['kernel']=='ntoskrnl.exe')
prior=json.loads((R/'installer-v7/ntoskrnl.exe.manifest.json').read_text())['output_sha256']
vm.mkdir(exist_ok=resume);(vm/'nvr').mkdir(exist_ok=resume)
shutil.copy2(old/'nvr/asus386.nvr',vm/'nvr/asus386.nvr')
shutil.copy2(old/'boot-cd-386.img',vm/'boot-cd-386.img')
source=old/'windows2000-v7-2gb.img';dest=vm/'windows2000-v8-2gb.img'
# Stream to a new file so NTFS compression inherited from the destination
# directory is retained when the host has limited free disk space.
if resume_copy:
 assert 0<dest.stat().st_size<source.stat().st_size
 with source.open('rb') as src,dest.open('rb') as dst:
  copied=0
  while piece:=dst.read(1<<20):
   assert piece==src.read(len(piece)), 'Incomplete copy prefix differs'
   copied+=len(piece)
 with source.open('rb') as src,dest.open('ab') as dst:
  src.seek(copied);shutil.copyfileobj(src,dst,1<<20)
else:
 with source.open('rb') as src,dest.open('xb') as dst:shutil.copyfileobj(src,dst,1<<20)
fs=FAT16(dest);path='/WINNT.1/SYSTEM32/NTOSKRNL.EXE'
assert sha(fs.content(path))==prior
e=fs.files[path];assert len(payload)==e['size']
assert sha(fs.content('/WINNT.1/SYSTEM32/DRIVERS/KSECDD.SYS'))=='4038e2e1a1a52edd0c2fcfc72ffaaf2639ed4468bd63ea4c797dbd2ce3d46772'
cb=fs.spc*fs.bps;clusters=fs.clusters(e['cluster']);ranges=[]
for i,c in enumerate(clusters):
 part=payload[i*cb:(i+1)*cb]
 if part:ranges.append((fs.dataat+(c-2)*cb,part))
assert sum(len(b) for _,b in ranges)==len(payload);fs.close()
with dest.open('r+b') as f:
 for at,b in ranges:f.seek(at);f.write(b)
# Full streaming comparison proves no other filesystem bytes changed.
allowed=[(a,a+len(b)) for a,b in ranges];changed=0
with source.open('rb') as a,dest.open('rb') as b:
 offset=0
 while x:=a.read(1<<20):
  y=b.read(len(x));assert len(y)==len(x)
  if x!=y:
   expected=bytearray(x)
   for at,piece in ranges:
    lo=max(at,offset);hi=min(at+len(piece),offset+len(x))
    if lo<hi:expected[lo-offset:hi-offset]=piece[lo-at:hi-at]
   assert bytes(expected)==y
   changed+=sum(v!=w for v,w in zip(x,y))
  offset+=len(x)
fs=FAT16(dest);assert fs.content(path)==payload;fs.close()
fs=FAT16(vm/'boot-cd-386.img');bootini=fs.content('/BOOT.INI');menu=fs.content('/MENU.LST');fs.close()
assert b'\\WINNT.1' in bootini and b'chainloader +1' in menu and b'/sos' not in bootini.lower()
replace_fat_file(vm/'boot-cd-386.img','/MENU.LST',menu.replace(b'v7',b'v8'))
cfg=(old/'86box.cfg').read_text().replace('windows2000-v7-2gb.img','windows2000-v8-2gb.img').replace('installer v7 experimental.iso','installer v8 experimental.iso')
cfg='\n'.join('uuid = '+str(uuid.uuid4()) if line.startswith('uuid = ') else line for line in cfg.splitlines())+'\n'
(vm/'86box.cfg').write_text(cfg)
report=dict(vm=str(vm),iso=str(iso),kernel_path=path,kernel_sha256=sha(payload),changed_main_disk_bytes=changed,only_kernel_data_changed=True,prior_vm_preserved=True,boot_ini_preserved=True,boot_logo_preserved=True,installation_directory='WINNT.1',cpu='Am386DX40',ram_mib=32,partition_mib=2048)
(R/'reports/iteration8-vm.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
