"""Relocate whole private FAT files and recover SYSTEM from its valid ALT.

Never writes the master. The entire prior private disk is retained by a verified
delta. Shared old clusters remain owned by other files and are not freed.
"""
import struct,math
from v66_common import *
from disk_delta_v66 import verify
from prepare_movzx_windows_v47 import FAT16
def relocate(path,payload):
    fs=FAT16(PRIVATE);entry=fs.files[path];old=fs.content(path);oldchain=fs.clusters(entry['cluster']);other=set()
    for name,e in fs.files.items():
        if name!=path:other.update(fs.clusters(e['cluster']))
    cluster_bytes=fs.spc*fs.bps;sectors=struct.unpack_from('<H',fs.read(fs.base,512),19)[0] or struct.unpack_from('<I',fs.read(fs.base,512),32)[0];maxcluster=(fs.base+sectors*fs.bps-fs.dataat)//cluster_bytes+1
    needed=math.ceil(len(payload)/cluster_bytes);free=[n for n in range(2,min(maxcluster+1,len(fs.fat)//2)) if struct.unpack_from('<H',fs.fat,n*2)[0]==0];assert len(free)>=needed;newchain=free[:needed];fat=bytearray(fs.fat)
    for n,c in enumerate(newchain):struct.pack_into('<H',fat,c*2,newchain[n+1] if n+1<len(newchain) else 0xffff)
    freed=[c for c in oldchain if c not in other]
    for c in freed:struct.pack_into('<H',fat,c*2,0)
    ranges=[]
    with PRIVATE.open('r+b') as disk:
        padded=payload.ljust(needed*cluster_bytes,b'\0')
        for n,c in enumerate(newchain):at=fs.dataat+(c-2)*cluster_bytes;disk.seek(at);disk.write(padded[n*cluster_bytes:(n+1)*cluster_bytes]);ranges.append([at,at+cluster_bytes])
        for n in range(fs.nf):at=fs.base+(fs.res+n*fs.spf)*fs.bps;disk.seek(at);disk.write(fat);ranges.append([at,at+len(fat)])
        disk.seek(entry['dir_offset']+26);disk.write(struct.pack('<HI',newchain[0],len(payload)));ranges.append([entry['dir_offset']+26,entry['dir_offset']+32]);disk.flush();os.fsync(disk.fileno())
    fs.close();check=FAT16(PRIVATE)
    try:
        assert check.content(path)==payload
        for n in range(check.nf):assert check.read(check.base+(check.res+n*check.spf)*check.bps,len(fat))==fat
        owners={};overlaps=[]
        for name,e in check.files.items():
            for c in check.clusters(e['cluster']):
                if c in owners:overlaps.append([c,owners[c],name])
                owners[c]=name
    finally:check.close()
    return dict(path=path,old_sha256=hashlib.sha256(old).hexdigest(),new_sha256=hashlib.sha256(payload).hexdigest(),old_chain=oldchain,new_chain=newchain,freed_unshared_clusters=freed,preserved_shared_clusters=sorted(set(oldchain)&other),write_ranges=ranges,remaining_overlaps=overlaps)
def main():
    storage(extra=16<<20);manifest=read(O/'boot/private-v65.delta.json');assert manifest['reconstruction_verified'];verify(O/'boot/private-v65.delta.gz')
    with PRIVATE.open('rb') as disk:assert hashlib.file_digest(disk,'sha256').hexdigest()==manifest['target_sha256'],'Private image changed; do not apply repair twice'
    fs=FAT16(PRIVATE)
    try:
        backup=fs.content('/WINNT.1/SYSTEM32/CONFIG/SYSTEM.ALT');log=fs.content('/B47LOG.TXT');before={p:hashlib.sha256(fs.content(p)).hexdigest() for p in fs.files}
    finally:fs.close()
    assert backup[:4]==b'regf' and struct.unpack_from('<I',backup,4)[0]==struct.unpack_from('<I',backup,8)[0]
    rows=[relocate('/WINNT.1/SYSTEM32/CONFIG/SYSTEM',backup),relocate('/B47LOG.TXT',log)]
    fs=FAT16(PRIVATE)
    try:
        after={p:hashlib.sha256(fs.content(p)).hexdigest() for p in fs.files};changed=[p for p in before if before[p]!=after[p]];assert changed==['/WINNT.1/SYSTEM32/CONFIG/SYSTEM'];assert not rows[-1]['remaining_overlaps']
    finally:fs.close()
    save('boot/private-repair.json',dict(rows=rows,changed_file_payloads=changed,backup_source='/WINNT.1/SYSTEM32/CONFIG/SYSTEM.ALT',backup_sha256=hashlib.sha256(backup).hexdigest(),all_other_file_payloads_unchanged=True,master_unchanged=True,security_protection_disabled=False,prior_disk_delta='boot/private-v65.delta.gz'))
    print('Private repair verified: SYSTEM recovered from own ALT; zero crosslinks; only SYSTEM payload changed',flush=True)
if __name__=='__main__':main()
