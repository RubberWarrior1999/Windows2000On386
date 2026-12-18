"""Relocate two private aliases, preserving every logical file byte and master."""
import ctypes as C
from ctypes import wintypes as W
import hashlib,json,math,msvcrt,os,struct,sys
from perf_storage_v59 import R,sha
from reset_private_slot_v66 import SLOT
from storage_budget_v66 import OUT,admit
from recover_windows_v57x import FAT16
from audit_fat_ownership_v66 import audit


def main(mode='all',revision=3):
    assert mode in ('all','csc-only')
    assert revision in (3,4)
    admit(16<<20,'small');journal=OUT/f'private-crosslink-repair-{revision:02d}.json';assert not journal.exists()
    assert json.loads((OUT/f'private-slot-reset-{revision:02d}.json').read_text())['status']=='RESET_VERIFIED'
    path=SLOT/'disk.img';before_SHA=sha(path);fs=FAT16(path);before=audit(fs,hashes=True)
    assert set(before['crosslinked_clusters'])=={'82','2239','2101'} and not before['short_chains'] and before['FAT_copies_equal']
    if mode=='csc-only':assert before_SHA=='71bd4ea06c53a3ea1a15dc2a3d25f5565853a21fe7e484c7ee5938adee266ba3'
    targets=['/WINNT.1/CSC/00000002']+(['/B47LOG.TXT'] if mode=='all' else []);fat=bytearray(fs.fat);patches=[];moves=[];cb=fs.spc*fs.bps
    for name in targets:
        entry=fs.files[name];data=fs.content(name);needed=max(1,math.ceil(len(data)/cb))
        boot=fs.read(fs.base,512);sectors=struct.unpack_from('<H',boot,19)[0] or struct.unpack_from('<I',boot,32)[0]
        maxcluster=(fs.base+sectors*fs.bps-fs.dataat)//cb+1
        free=[c for c in range(min(maxcluster,len(fat)//2-1),2,-1) if struct.unpack_from('<H',fat,c*2)[0]==0][:needed]
        assert len(free)==needed
        for i,c in enumerate(free):
            struct.pack_into('<H',fat,c*2,free[i+1] if i+1<len(free) else 0xffff)
            patches.append((fs.dataat+(c-2)*cb,data[i*cb:(i+1)*cb].ljust(cb,b'\0')))
        patches.append((entry['dir_offset']+26,struct.pack('<H',free[0])))
        moves.append(dict(path=name,old_clusters=fs.clusters(entry['cluster']),new_clusters=free,logical_bytes=len(data),SHA256=hashlib.sha256(data).hexdigest()))
    for index in range(fs.nf):
        for move in moves:
            for c in move['new_clusters']:patches.append((fs.base+(fs.res+index*fs.spf)*fs.bps+c*2,bytes(fat[c*2:c*2+2])))
    assert max(at+len(raw) for at,raw in patches)<=path.stat().st_size,'Do not extend the disk image'
    fs.close();record=dict(status='PREPARED',disk=str(path),before_SHA256=before_SHA,moves=moves,
        reference_modified=False,all_logical_file_bytes_must_remain_equal=True,old_shared_FAT_links_not_modified=True,
        before_ownership=before,patch_ranges=[dict(offset=at,bytes=len(raw),SHA256=hashlib.sha256(raw).hexdigest()) for at,raw in patches])
    journal.write_text(json.dumps(record,indent=2))
    k=C.WinDLL('kernel32',use_last_error=True);k.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE];k.CreateFileW.restype=W.HANDLE
    handle=k.CreateFileW(str(path.resolve()),0xc0000000,0,None,3,0,None);assert handle not in (None,C.c_void_p(-1).value),C.get_last_error()
    with os.fdopen(msvcrt.open_osfhandle(handle,os.O_RDWR|os.O_BINARY),'r+b') as stream:
        assert hashlib.file_digest(stream,'sha256').hexdigest()==before_SHA
        for at,raw in patches:stream.seek(at);assert stream.write(raw)==len(raw)
        stream.flush();os.fsync(stream.fileno())
    fs=FAT16(path)
    try:after=audit(fs,hashes=True)
    finally:fs.close()
    assert set(after['crosslinked_clusters'])==({'2101'} if mode=='csc-only' else set()) and not after['short_chains'] and after['FAT_copies_equal']
    assert before['logical_file_SHA256']==after['logical_file_SHA256']
    record.update(status='PRIVATE_FILESYSTEM_ALIAS_REPAIR_VERIFIED_BOOT_PENDING',after_SHA256=sha(path),after_ownership=after,
        all_logical_file_SHA256_equal=True,files_checked=after['files'],directory_and_file_crosslinks_after=len(after['crosslinked_clusters']),mode=mode)
    journal.write_text(json.dumps(record,indent=2));print(record['status'],record['files_checked'],flush=True)


if __name__=='__main__':main(sys.argv[1] if len(sys.argv)>1 else 'all',int(sys.argv[2]) if len(sys.argv)>2 else 3)
