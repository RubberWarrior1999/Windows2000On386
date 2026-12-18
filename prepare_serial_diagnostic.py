"""Separate disposable reproduction from stopped v16; never copies/writes live v17."""
from pathlib import Path
import sys,ctypes,hashlib,shutil,json,struct,uuid
from datetime import datetime,timezone
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'nt4-386-audit'))
from inspect_installed_boot import FAT16
src=R/'vm/windows2000-386-v16'
dst=R/'vm/serial-diagnostic-v17'
assert not dst.exists()
disk=src/'windows2000-v16-2gb.img'
# Exclusive read handle proves source is not opened by an emulator.
k=ctypes.WinDLL('kernel32',use_last_error=True)
k.CreateFileW.restype=ctypes.c_void_p
k.CreateFileW.argtypes=[ctypes.c_wchar_p,ctypes.c_uint,ctypes.c_uint,ctypes.c_void_p,ctypes.c_uint,ctypes.c_uint,ctypes.c_void_p]
h=k.CreateFileW(str(disk),0x80000000,0,None,3,0,None)
assert h not in (None,ctypes.c_void_p(-1).value),ctypes.get_last_error()
k.CloseHandle.argtypes=[ctypes.c_void_p];k.CloseHandle(h)
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
expect='f7b7d8f1506a7a1acc6dac5fe21f178dbded5580e8c3e6d22a4b59d1c57da871'
assert sha(disk)==expect
assert shutil.disk_usage(R).free>disk.stat().st_size+512*1024*1024
dst.mkdir();shutil.copytree(src/'nvr',dst/'nvr')
shutil.copy2(src/'boot-cd-386.img',dst/'boot-cd-386.img')
target=dst/'diagnostic.img';shutil.copy2(disk,target)
assert sha(target)==expect
fs=FAT16(target);e=fs.files['/WINNT.1/SYSTEM32/NTOSKRNL.EXE']
old=fs.content('/WINNT.1/SYSTEM32/NTOSKRNL.EXE')
assert old==(R/'installer-v16/ntoskrnl.exe').read_bytes()
payload=(R/'installer-v17/ntoskrnl.exe').read_bytes();cb=fs.spc*fs.bps
clusters=fs.clusters(e['cluster']);assert len(payload)<=len(clusters)*cb
padded=payload.ljust(len(clusters)*cb,b'\0')
with target.open('r+b') as f:
 for i,c in enumerate(clusters):
  f.seek(fs.dataat+(c-2)*cb);f.write(padded[i*cb:(i+1)*cb])
 f.seek(e['dir_offset']+28);f.write(struct.pack('<I',len(payload)))
fs.close();fs=FAT16(target);assert fs.content('/WINNT.1/SYSTEM32/NTOSKRNL.EXE')==payload;fs.close()
cfg=(src/'86box.cfg').read_text().replace('windows2000-v16-2gb.img','diagnostic.img').replace('installer v16 experimental.iso','installer v17 experimental.iso')
assert 'mouse_type = msserial' in cfg
cfg='\n'.join('uuid = '+str(uuid.uuid4()) if l.startswith('uuid = ') else l for l in cfg.splitlines())+'\n'
(dst/'86box.cfg').write_text(cfg)
report=dict(utc=datetime.now(timezone.utc).isoformat(),source=str(disk),source_sha256=expect,vm=str(dst),disk=str(target),kernel_sha256=hashlib.sha256(payload).hexdigest(),mouse='msserial',live_v17_untouched=True)
(R/'reports/v17-serial-rootcause-20261012/clone.json').write_text(json.dumps(report,indent=2))
print(json.dumps(report,indent=2))
