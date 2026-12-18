"""Create a private follow-up VM; earlier VM disks/configs are preserved."""
from pathlib import Path
import json,sys,shutil,uuid,hashlib
R=Path(__file__).resolve().parent;N=int(sys.argv[1]);assert N>=4
VM=R/f'vm/windows2000-386-v{N}';OLD=R/'vm/windows2000-386-v3';ISO=R.parent/f'Windows 2000 - 386 installer v{N} experimental.iso'
assert not VM.exists()
media=json.loads((R/f'reports/iteration{N}-iso.json').read_text())
with ISO.open('rb') as f:assert hashlib.file_digest(f,'sha256').hexdigest()==media['output_iso_sha256']
VM.mkdir();(VM/'nvr').mkdir();shutil.copy2(OLD/'boot-cd-386.img',VM/'boot-cd-386.img');shutil.copy2(OLD/'nvr/asus386.nvr',VM/'nvr/asus386.nvr')
from prepare_iteration1_vm import replace_fat_file
menu=f'timeout 1\r\ndefault 0\r\ntitle Windows 2000 v{N} - direct SETUPLDR - 386\r\ncdrom --init\r\nmap --hook\r\nroot (cd0)\r\nchainloader (cd0)/I386/SETUPLDR.BIN\r\nboot\r\n'.encode('ascii')
replace_fat_file(VM/'boot-cd-386.img','/MENU.LST',menu)
disk=VM/f'windows2000-v{N}-blank.img';size=512*63*16*1024
with disk.open('xb') as f:f.truncate(size)
cfg=(OLD/'86box.cfg').read_text();assert cfg.count('Windows 2000 - 386 installer v3 experimental.iso')==1
cfg=cfg.replace('Windows 2000 - 386 installer v3 experimental.iso',ISO.name).replace('windows2000-v3-blank.img',disk.name)
cfg='\n'.join(f'uuid = {uuid.uuid4()}' if s.startswith('uuid = ') else s for s in cfg.splitlines())+'\n';(VM/'86box.cfg').write_text(cfg)
report=dict(vm=str(VM),iso=str(ISO),iso_sha256=media['output_iso_sha256'],cpu='Am386DX40',fpu='387',ram_mib=32,disk_bytes=size,prior_vms_preserved=True,boot_observed=False)
(R/f'reports/iteration{N}-vm.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
