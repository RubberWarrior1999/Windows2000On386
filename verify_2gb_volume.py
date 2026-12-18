"""Read-only verification of the new partition and its FAT16 boot record."""
from pathlib import Path
import json,struct,sys,hashlib
R=Path(__file__).resolve().parent;N=int(sys.argv[1]);disk=R/f'vm/windows2000-386-v{N}/windows2000-v{N}-2gb.img'
with disk.open('rb') as f:
 m=f.read(512);start,size=struct.unpack_from('<II',m,454);f.seek(start*512);v=f.read(512)
assert m[510:]==v[510:]==b'\x55\xaa'
bps=struct.unpack_from('<H',v,11)[0];spc=v[13];res=struct.unpack_from('<H',v,14)[0];nf=v[16];root=struct.unpack_from('<H',v,17)[0];spf=struct.unpack_from('<H',v,22)[0]
total=struct.unpack_from('<H',v,19)[0] or struct.unpack_from('<I',v,32)[0]
clusters=(total-res-nf*spf-(root*32+bps-1)//bps)//spc
assert start==63 and size==total==4194304 and bps==512 and 4085<=clusters<65525 and m[450]==0x0e
report=dict(disk=str(disk),partition_mib=2048,partition_bytes=size*bps,start_lba=start,partition_sectors=size,partition_type=hex(m[450]),filesystem='FAT16',oem=v[3:11].decode('ascii'),sectors_per_cluster=spc,cluster_bytes=spc*bps,data_clusters=clusters,mbr_sha256=hashlib.sha256(m).hexdigest(),vbr_sha256=hashlib.sha256(v).hexdigest(),format_completed=True,installation_complete=False,read_only=True)
(R/f'reports/iteration{N}-2gb-volume.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
