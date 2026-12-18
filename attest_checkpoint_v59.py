"""Read-only final VGA attestation from a closed, frozen private v59 capture.

Uses the exact-kernel passive paging contract. It never attaches to a live VM.
The image lock prevents writers during all disk reads and identity checks.
"""
import gzip,hashlib,json,struct,sys
from perf_storage_v59 import R,OUT,sha,locked_read
from perf_pagefile_v59 import Snapshot,KERNEL,Unavailable
from recover_windows_v57x import FAT16,O

def main(label):
    assert label and all(c.isalnum() or c=='-' for c in label)
    case=OUT/'windows'/label;runtime=R/'reports'/('perf-v59-'+label)
    target=case/'VGA-FINAL-ATTESTATION.json';assert not target.exists()
    result=json.loads((case/'result.json').read_text());raw=json.loads((runtime/'result.json').read_text())
    assert result['stopped_snapshot'] and raw['stopped_snapshot'] and result['kernel_present']
    assert not any(int(x,16) for x in result['bugcheck'])
    assert any(p['name'].lower()=='explorer.exe' for p in result['processes'])
    disk=case/'vm/disk.img';ram_path=runtime/'guest-ram.bin';ram=ram_path.read_bytes()
    with locked_read(disk) as guard:
        disk_hash=hashlib.file_digest(guard,'sha256').hexdigest()
        fs=FAT16(disk)
        try:
            pagefile=fs.content('/PAGEFILE.SYS')
            names=['/WINNT.1/SYSTEM32/NTOSKRNL.EXE','/WINNT.1/SYSTEM32/KERNEL32.DLL','/WINNT.1/SYSTEM32/VGA.DLL']
            images={name:hashlib.sha256(fs.content(name)).hexdigest() for name in names}
            logs={p:fs.content(p).decode(errors='replace') for p in ['/B59LOAD.TXT','/B59APP.TXT','/B59SORT.TXT','/B59COPY.TXT'] if p in fs.files}
        finally:fs.close()
        assert images[names[0]]==KERNEL and images[names[2]]==sha(O/'engquery/vga.dll')
        assert images[names[1]]=='a910aad800e041dd4f25f5838db57de674b4ef449eac79c1b513fe28a0a50ce6'
        assert logs==result['own_probe_logs']
        assert 'END V59 COMBINED LOAD PASS' in logs['/B59LOAD.TXT'] and 'END V59 APPLICATIONS PASS' in logs['/B59APP.TXT']
        capture_id=sha(runtime/'result.json');pf_hash=hashlib.sha256(pagefile).hexdigest()
        s=Snapshot(ram,{0:pagefile},kernel_SHA256=KERNEL,RAM_SHA256=sha(ram_path),pagefile_SHA256={0:pf_hash},capture_id=capture_id)
        root=int(result['CR3'],16);roots={root:['captured CPU']}
        for p in result['processes']:
            try:
                dtb=int.from_bytes(s.read(root,int(p['eprocess'],16)+0x18,4),'little')
                if dtb and not dtb%4096 and dtb+4096<=len(ram):roots.setdefault(dtb,[]).append(p['name'])
            except Unavailable:pass
        m=json.loads((O/'engquery/manifest.json').read_text());stub=bytes.fromhex(m['stub_hex']);hits=[]
        for kind,backing in [('RAM',ram),('PAGEFILE 0',pagefile)]:
            at=0
            while True:
                at=backing.find(stub,at)
                if at<0:break
                if at>=32:hits.append((kind,at-32))
                at+=1
        plans=next(x for x in json.loads((R/'installer-v41/graphics.json').read_text())['modules'] if x['module']=='vga.dll')['selected']
        observations=[];seen=set()
        for dtb,processes in roots.items():
            for d in range(512,1024):
                pd=s.u32(dtb+d*4)
                if not pd&1 or pd&128 or (pd&~4095)+4096>len(ram):continue
                for t in range(1024):
                    pt=s.u32((pd&~4095)+t*4)
                    for kind,stateoff in hits:
                        page=stateoff&~4095
                        if kind=='RAM':
                            if (pt&0xfffff001)!=(page|1):continue
                        elif pt&0xc01 or (pt>>1)&15 or not pt>>12 or (pt&~4095)!=page:continue
                        stateva=(d<<22)+(t<<12)+(stateoff&4095);base=stateva-m['state_RVA']
                        if (dtb,base) in seen:continue
                        seen.add((dtb,base))
                        try:
                            assert s.read(dtb,base+m['stub_RVA'],len(stub))==stub
                            state=list(struct.unpack('<4I',s.read(dtb,stateva,16)));sites=[]
                            for n,p in enumerate(plans):
                                size=p.get('patch_size',p['window_size']);expected=b'\xe9'+struct.pack('<I',(p['thunk_rva']-p['rva']-5)&0xffffffff)+b'\x90'*(size-5)
                                actual=s.read(dtb,base+p['rva'],size);flag=s.read(dtb,base+0x15b00+n,1)[0]
                                sites.append(dict(RVA=p['rva'],actual=actual.hex(),expected=expected.hex(),flag=flag,matches=actual==expected and flag==1))
                            observations.append(dict(CR3=hex(dtb),processes=processes,VGA_base=hex(base),state=state,state_backing=kind,sites=sites,all_thirteen_match=len(sites)==13 and all(x['matches'] for x in sites)))
                        except (Unavailable,AssertionError) as e:observations.append(dict(CR3=hex(dtb),VGA_base=hex(base),unavailable=str(e)))
        assert any(o.get('state')==[1,1,3,1] and o.get('all_thirteen_match') for o in observations),'No complete qualified VGA mapping'
        archive=case/'captured-PAGEFILE.SYS.gz';assert not archive.exists()
        with gzip.open(archive,'xb',compresslevel=1) as f:f.write(pagefile)
        assert hashlib.sha256(gzip.decompress(archive.read_bytes())).hexdigest()==pf_hash
        guard.seek(0);assert hashlib.file_digest(guard,'sha256').hexdigest()==disk_hash
    report=dict(status='PASS_FROZEN_EXPLORER_PROBE_VGA',capture_id=capture_id,disk_SHA256=disk_hash,RAM_SHA256=sha(ram_path),pagefile_SHA256=pf_hash,pagefile_archive_SHA256=sha(archive),pagefile_archive_roundtrip=True,binaries=images,logs=logs,session_observations=observations,reads=s.observations,simultaneous_capture_basis='Harness suspended the private process before RAM read and terminated it without resuming; final disk opened without write sharing. Hashes identify artifacts, not chronology by themselves.',guest_writes=False,production_promoted=False,full_stability_certified=False)
    target.write_text(json.dumps(report,indent=2));print(report['status'],len(observations),'session mappings',flush=True)

if __name__=='__main__':main(sys.argv[1])
