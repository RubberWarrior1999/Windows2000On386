"""Stage a verified boot-disk copy with /noguiboot removed; leave live disk alone."""
from pathlib import Path
from datetime import datetime, timezone
import sys, json, hashlib, struct
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'nt4-386-audit'))
from inspect_installed_boot import FAT16
vm=R/'vm/windows2000-386-v16'
source=vm/'boot-cd-386.img'
stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
out=R/'reports'/('v16-boot-logo-'+stamp)
out.mkdir()
fs=FAT16(source)
before=source.read_bytes()
boot=fs.content('/BOOT.INI')
assert boot.lower().count(b' /noguiboot')==1
after_boot=boot.replace(b' /noguiboot',b'')
assert b'/noguiboot' not in after_boot.lower()
entry=fs.files['/BOOT.INI']; cb=fs.spc*fs.bps
clusters=fs.clusters(entry['cluster'])
after=bytearray(before); ranges=[]
padded=after_boot.ljust(len(clusters)*cb,b'\0')
for k,c in enumerate(clusters):
 at=fs.dataat+(c-2)*cb
 after[at:at+cb]=padded[k*cb:(k+1)*cb]
 ranges.append((at,at+cb))
at=entry['dir_offset']+28
struct.pack_into('<I',after,at,len(after_boot)); ranges.append((at,at+4))
original_files={n:hashlib.sha256(fs.content(n)).hexdigest() for n in fs.files if n!='/BOOT.INI'}
fs.close()
assert all(any(a<=i<b for a,b in ranges) for i,(x,y) in enumerate(zip(before,after)) if x!=y)
(out/'boot-cd-386.original.img').write_bytes(before)
staged=out/'boot-cd-386.logo-enabled.img'
staged.write_bytes(after)
check=FAT16(staged)
assert check.content('/BOOT.INI')==after_boot
assert original_files=={n:hashlib.sha256(check.content(n)).hexdigest() for n in check.files if n!='/BOOT.INI'}
check.close()
assert source.read_bytes()==before,'Live boot disk changed during preparation; do not apply'
report={'utc':datetime.now(timezone.utc).isoformat(),'source':str(source),'staged':str(staged),
 'backup':str(out/'boot-cd-386.original.img'),'before_sha256':hashlib.sha256(before).hexdigest(),
 'after_sha256':hashlib.sha256(after).hexdigest(),'only_boot_ini_and_length_changed':True,
 'other_files_verified_unchanged':True,'live_disk_modified':False,'applied':False,
 'boot_ini_before':boot.decode('ascii'),'boot_ini_after':after_boot.decode('ascii')}
(out/'preparation.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
print(json.dumps(report,indent=2))
