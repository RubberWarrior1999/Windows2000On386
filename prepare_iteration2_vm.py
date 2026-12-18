"""Fresh v2 test VM; prior disk and configuration are preserved."""
from pathlib import Path
import json,sys,shutil,uuid,hashlib
R=Path(__file__).resolve().parent
VM=R/'vm/windows2000-386-v2';OLD=R/'vm/windows2000-386-v1'
ISO=R.parent/'Windows 2000 - 386 installer v2 experimental.iso'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
assert not VM.exists()
media=json.loads((R/'reports/iteration2-iso.json').read_text())
assert sha(ISO)==media['output_iso_sha256']
VM.mkdir();(VM/'nvr').mkdir()
shutil.copy2(OLD/'boot-cd-386.img',VM/'boot-cd-386.img')
shutil.copy2(OLD/'nvr/asus386.nvr',VM/'nvr/asus386.nvr')
from prepare_iteration1_vm import replace_fat_file
menu=b'''timeout 5
default 0
title Windows 2000 v2 - 386 - kernel CPU gate bypass
cdrom --init
map --hook
root (cd0)
chainloader (cd0)
boot
'''
replace_fat_file(VM/'boot-cd-386.img','/MENU.LST',menu)
disk=VM/'windows2000-v2-blank.img';n=512*63*16*4096
with disk.open('xb') as f:f.truncate(n)
cfg=(OLD/'86box.cfg').read_text()
oldiso='Windows 2000 - 386 installer v1 experimental.iso'
assert cfg.count(oldiso)==1 and cfg.count('windows2000-v1-blank.img')==1
cfg=cfg.replace(oldiso,ISO.name).replace('windows2000-v1-blank.img',disk.name)
lines=cfg.splitlines();lines=[f'uuid = {uuid.uuid4()}' if s.startswith('uuid = ') else s for s in lines]
(VM/'86box.cfg').write_text('\n'.join(lines)+'\n',encoding='utf-8')
report={'vm':str(VM),'emulator':str(R/'emulator52/86Box.exe'),
 'roms':str(R.parent/'nt4-386-audit/emulator52/roms'),'iso':str(ISO),
 'iso_sha256':media['output_iso_sha256'],'cpu':'Am386DX40','fpu':'387','ram_mib':32,
 'fresh_disk_bytes':n,'prior_vm_preserved':True,'boot_observed':False,
 'shortcut':str(R.parent/'Windows 2000 - 386 v2.lnk')}
(R/'reports/iteration2-vm.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
print(json.dumps(report,indent=2))
