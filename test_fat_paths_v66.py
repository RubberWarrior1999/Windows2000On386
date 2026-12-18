"""Compare bounded lookups with full independent inventory on immutable state."""
import struct
from v66_common import *
from fat_paths_v66 import FATPaths
from fat_owners_v66 import AuditFAT,Overlay

def main():
    delta=O/'boot/private-XTIDE-BPB-shutdown-pending.delta.gz';classic=AuditFAT(delta=delta);fast=FATPaths(Overlay(delta));rows=[]
    try:
        paths=['/DX66.PHS','/DX66CTL.TXT','/DX66COM1.TXT','/WINNT.1/SYSTEM32/CONFIG/SYSTEM','/WINNT.1/SYSTEM32/CONFIG/SYSEVENT.EVT','/WINNT.1/SYSTEM32/HAL.DLL','/NTLDR','/BOOT.INI']
        for path in paths:
            a=classic.content(path);b=fast.content(path.lower());assert a==b
            assert fast.content(path,limit=8)==a[:8];rows.append(dict(path=path,SHA256=hashlib.sha256(a).hexdigest(),bytes=len(a)))
        assert not fast.exists('/NOTHERE.TXT');assert fast.exists('/DX66.PHS');normal_reads=dict(calls=fast.read_calls,bytes=fast.read_bytes)
        system=fast.lookup('/WINNT.1/SYSTEM32/CONFIG/SYSTEM');fatat=fast.base+fast.res*fast.bps+system['cluster']*2
    finally:classic.close();fast.close()
    negative=[]
    for value,expected in [(system['cluster'],'cyclic'),(0xffff,'Truncated')]:
        overlay=Overlay(delta);block=fatat//overlay.block*overlay.block;overlay.base.seek(block);raw=bytearray(overlay.blocks.get(block,overlay.base.read(overlay.block)));struct.pack_into('<H',raw,fatat-block,value);overlay.blocks[block]=bytes(raw);reader=FATPaths(overlay)
        try:
            try:reader.content('/WINNT.1/SYSTEM32/CONFIG/SYSTEM');raise AssertionError('Corrupt chain accepted')
            except ValueError as error:assert expected in str(error);negative.append(str(error))
        finally:reader.close()
    save('boot/bounded-FAT-reader-tests.json',dict(immutable_delta=str(delta),rows=rows,negative_regressions=negative,read_counters=normal_reads,scope='Read-only named progress files; global allocation/crosslink ownership still requires AuditFAT',master_or_private_mutated=False))
    print('Bounded FAT reader PASS',len(rows),'files, missing and two corrupt-chain cases',flush=True)

if __name__=='__main__':main()
