"""Exact VGA fingerprint through validated NT5 PTEs; no guessed transition frames."""
import argparse,json,struct
from perf_storage_v59 import R,OUT as STORE,sha
from perf_storage_objects_v59 import Memory
from owned_transition_v60 import OwnedMemory
from recover_windows_v57x import O

def main(label):
    assert label.startswith('perf-v63-') and all(c.isalnum() or c=='-' for c in label)
    runtime=R/'reports'/label;case=STORE/'windows'/label.removeprefix('perf-');result=json.loads((runtime/'result.json').read_text());assert result['stopped_snapshot']
    ram=(runtime/'guest-ram.bin').read_bytes();pf=(case/'PAGEFILE.raw').read_bytes();root=int(result['CR3'],16);kernel=Memory(ram,root)
    m=json.loads((O/'engquery/manifest.json').read_text());stub=bytes.fromhex(m['stub_hex']);positions=[];at=0
    while True:
        at=pf.find(stub,at)
        if at<0:break
        positions.append(at);at+=1
    plans=next(x for x in json.loads((R/'installer-v41/graphics.json').read_text())['modules'] if x['module']=='vga.dll')['selected']
    observations=[];failures=[];roots={}
    for p in result['processes']:
        ep=int(p['eprocess'],16)
        try:
            assert kernel.d(ep+0x9c)==p['pid'];cr3=kernel.d(ep+0x18)
            roots.setdefault(cr3,dict(eprocess=ep,processes=[]))['processes'].append(p['name'])
        except (ValueError,AssertionError):continue
    for cr3,scope in roots.items():
        try:mem=OwnedMemory(ram,cr3,pf,root,eprocess=scope['eprocess'])
        except (ValueError,AssertionError) as exc:failures.append(dict(CR3=cr3,stage='OwnedMemory',reason=str(exc)));continue
        for pa in positions:
            page=pa&~4095
            for d in range(512,1024):
                pd=kernel.u(cr3+d*4)
                if not pd&1 or pd&128 or (pd&~4095)+4096>len(ram):continue
                for t in range(1024):
                    pte=kernel.u((pd&~4095)+t*4)
                    if pte&0xc01 or (pte>>1)&15 or pte&~4095!=page:continue
                    stubva=(d<<22)+(t<<12)+(pa&4095);base=stubva-m['stub_RVA']
                    try:
                        assert mem.read(stubva,len(stub))==stub
                        state=list(struct.unpack('<4I',mem.read(base+m['state_RVA'],16)))
                        sites=[]
                        for n,p in enumerate(plans):
                            size=p.get('patch_size',p['window_size']);expected=b'\xe9'+struct.pack('<I',(p['thunk_rva']-p['rva']-5)&0xffffffff)+b'\x90'*(size-5)
                            actual=mem.read(base+p['rva'],size);flag=mem.read(base+0x15b00+n,1)[0]
                            sites.append(dict(RVA=p['rva'],actual=actual.hex(),expected=expected.hex(),matches=actual==expected,flag=flag))
                        query=mem.d(base+m['query_IAT_RVA']);row=dict(CR3=cr3,base=base,processes=scope['processes'],state=state,stub_pagefile_offset=pa,sites=sites,query_target=query,query_prefix=mem.read(query,12).hex(),all13=state==[1,1,3,1] and len(sites)==13 and all(s['matches'] and s['flag']==1 for s in sites),ownership_reads=[x for x in mem.used if isinstance(x,dict)])
                        observations.append(row)
                    except (ValueError,AssertionError,struct.error) as exc:failures.append(dict(CR3=cr3,base=base,stage='VGA_fingerprint',reason=str(exc)))
    report=dict(frozen=True,RAM_SHA256=sha(runtime/'guest-ram.bin'),PAGEFILE_SHA256=sha(case/'PAGEFILE.raw'),source_VGA_SHA256=sha(O/'engquery/vga.dll'),exact_stub_pagefile_offsets=positions,observations=observations,failures=failures,all13=any(x['all13'] for x in observations),scope='Software nonpresent nonprototype nontransition PTE index0 ties an exact stub to the captured PAGEFILE; all reads then use the same source-bound NT5 OwnedMemory. Unproven transition ownership is rejected.',functional_stability_certified=False,production_promoted=False)
    dest=R/'reports/performance-v63'/('paged-VGA-'+label+'.json');assert not dest.exists();dest.write_text(json.dumps(report,indent=2));print('PAGED_VGA',len(observations),'all13',report['all13'],'failures',len(failures))

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('label');main(p.parse_args().label)
