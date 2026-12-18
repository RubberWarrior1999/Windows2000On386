"""Create a private raw disk with exactly one 2048-MiB primary partition.

The partition is deliberately unformatted for Windows Setup to format. The
10-MiB GRUB boot disk and prior 504-MiB test disk are not altered.
"""
from pathlib import Path
import struct,json,hashlib,uuid
R=Path(__file__).resolve().parent;VM=R/'vm/windows2000-386-v4'
DISK=VM/'windows2000-v4-2gb.img';assert not DISK.exists()
geometry=(4390,16,63);total=geometry[0]*geometry[1]*geometry[2]
start=63;sectors=2048*1024*1024//512;assert start+sectors<total
def chs(lba):
 c=lba//(16*63);h=lba//63%16;s=lba%63+1
 if c>1023:c,h,s=1023,15,63
 return bytes([h,s|((c>>2)&0xc0),c&255])
mbr=bytearray(512);disk_id=uuid.uuid4().int&0xffffffff;struct.pack_into('<I',mbr,440,disk_id)
mbr[446:462]=bytes([0])+chs(start)+bytes([7])+chs(start+sectors-1)+struct.pack('<II',start,sectors)
mbr[510:512]=bytes.fromhex('55aa')
with DISK.open('xb') as f:f.truncate(total*512);f.seek(0);f.write(mbr)
with DISK.open('rb') as f:
 assert f.read(512)==mbr;f.seek(start*512);assert f.read(4096)==bytes(4096)
assert DISK.stat().st_size==total*512
report=dict(disk=str(DISK),disk_bytes=total*512,disk_mib=total*512/1048576,geometry=dict(cylinders=4390,heads=16,sectors=63),partition_start_lba=start,partition_sectors=sectors,partition_bytes=sectors*512,partition_mib=2048,partition_type='07, intended NTFS, unformatted',boot_disk_unchanged=True,prior_504mib_disk_preserved=True,mbr_sha256=hashlib.sha256(mbr).hexdigest(),disk_signature=hex(disk_id),attached=False)
(R/'reports/iteration4-2gb-disk.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
