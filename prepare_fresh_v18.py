"""Prepare an independent v18 test VM; no previous VM image is modified."""
from pathlib import Path
import hashlib,json,shutil,struct,sys,uuid
from datetime import datetime,timezone
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'nt4-386-audit'))
from inspect_installed_boot import FAT16
from prepare_iteration1_vm import replace_fat_file
V=R/'vm/windows2000-386-v18'; old=R/'vm/windows2000-386-v17'
iso=R.parent/'Windows 2000 - 386 installer v18 experimental.iso'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
assert sha(iso)=='a146f0530d8125bf4731af684a6e9bb21d625369668e46a2cd814a5ab28468e7'
assert not V.exists()
size=4390*16*63*512
assert shutil.disk_usage(R).free>size+256*1024**2
V.mkdir();(V/'nvr').mkdir()
for p in (old/'nvr').glob('*.nvr'):shutil.copy2(p,V/'nvr'/p.name)
boot=V/'boot-cd-386.img'
shutil.copy2(R/'vm/windows2000-386-v3/boot-cd-386.img',boot)
f=FAT16(boot);grldr=f.content('/GRLDR');f.close()
assert hashlib.sha256(grldr).hexdigest()=='61cf773316e83f815566726dc6b134c49b543e074f09901d2d6af835757a9922'
menu=b'timeout 1\r\ndefault 0\r\ntitle Windows 2000 v18 - fresh CD install - 386\r\ncdrom --init\r\nmap --hook\r\nroot (cd0)\r\nchainloader (cd0)/I386/SETUPLDR.BIN\r\nboot\r\n'
replace_fat_file(boot,'/MENU.LST',menu)
disk=V/'windows2000-v18-2gb.img'
start=63;sectors=2048*1024**2//512
def chs(lba):
 c=lba//1008;h=lba//63%16;s=lba%63+1
 if c>1023:c,h,s=1023,15,63
 return bytes([h,s|((c>>2)&0xc0),c&255])
mbr=bytearray(512);struct.pack_into('<I',mbr,440,uuid.uuid4().int&0xffffffff)
mbr[446:462]=bytes([0])+chs(start)+bytes([7])+chs(start+sectors-1)+struct.pack('<II',start,sectors)
mbr[510:512]=b'\x55\xaa'
with disk.open('xb') as f:f.truncate(size);f.seek(0);f.write(mbr)
cfg=(old/'86box.cfg').read_text().replace('windows2000-v17-2gb.img',disk.name).replace('Windows 2000 - 386 installer v17 experimental.iso',iso.name)
cfg='\n'.join('uuid = '+str(uuid.uuid4()) if l.startswith('uuid = ') else l for l in cfg.splitlines())+'\n'
assert 'v17' not in cfg
(V/'86box.cfg').write_text(cfg)
report=dict(utc=datetime.now(timezone.utc).isoformat(),vm=str(V),iso=str(iso),iso_sha256=sha(iso),disk=str(disk),disk_bytes=size,partition_mib=2048,disk_created_blank=True,partition_unformatted=True,boot_disk_sha256=sha(boot),grldr_sha256=hashlib.sha256(grldr).hexdigest(),menu=menu.decode(),cpu='Am386DX40',ram_mib=32,board='c747',mouse='logibus',previous_vms_modified=False,boot_observed=False,installation_complete=False)
(R/'reports/iteration18-vm.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
