"""Clone the stopped v4 installation disk for the v5 formatter experiment."""
from pathlib import Path
import shutil,json,hashlib,uuid,sys
R=Path(__file__).resolve().parent;N=int(sys.argv[1]) if len(sys.argv)>1 else 5;assert N>=5
old=R/f'vm/windows2000-386-v{N-1}';vm=R/f'vm/windows2000-386-v{N}'
iso=R.parent/f'Windows 2000 - 386 installer v{N} experimental.iso'
assert not vm.exists()
media=json.loads((R/f'reports/iteration{N}-iso.json').read_text())
with iso.open('rb') as f:assert hashlib.file_digest(f,'sha256').hexdigest()==media['output_iso_sha256']
disk=old/f'windows2000-v{N-1}-2gb.img'
with disk.open('rb') as f:mbr=f.read(512)
assert int.from_bytes(mbr[454:458],'little')==63
assert int.from_bytes(mbr[458:462],'little')==4194304
vm.mkdir();(vm/'nvr').mkdir()
shutil.copy2(old/'nvr/asus386.nvr',vm/'nvr/asus386.nvr')
shutil.copy2(old/'boot-cd-386.img',vm/'boot-cd-386.img')
shutil.copy2(disk,vm/f'windows2000-v{N}-2gb.img')
from prepare_iteration1_vm import replace_fat_file
menu=f'timeout 1\r\ndefault 0\r\ntitle Windows 2000 v{N} - direct SETUPLDR - 386\r\ncdrom --init\r\nmap --hook\r\nroot (cd0)\r\nchainloader (cd0)/I386/SETUPLDR.BIN\r\nboot\r\n'.encode('ascii')
replace_fat_file(vm/'boot-cd-386.img','/MENU.LST',menu)
cfg=(old/'86box.cfg').read_text().replace(f'windows2000-v{N-1}-2gb.img',f'windows2000-v{N}-2gb.img').replace(f'installer v{N-1} experimental.iso',f'installer v{N} experimental.iso')
cfg='\n'.join(f'uuid = {uuid.uuid4()}' if s.startswith('uuid = ') else s for s in cfg.splitlines())+'\n'
(vm/'86box.cfg').write_text(cfg)
report=dict(vm=str(vm),iso=str(iso),iso_sha256=media['output_iso_sha256'],cpu='Am386DX40',fpu='387',ram_mib=32,disk_bytes=disk.stat().st_size,partition_mib=2048,prior_vms_preserved=True,boot_observed=False)
(R/f'reports/iteration{N}-vm.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
