"""Differential final UP kernel XCHG loops and exact cold restoration."""
import json,copy
import direct_386_backend as d
import test_direct_386_backend as t
import test_advanced_386 as a
R=d.R;O=R/'installer-v34'

def main():
    m=json.loads((O/'ntoskrnl.exe.manifest.json').read_text());raw=(O/'ntoskrnl.exe').read_bytes();old=(R/'installer-v32/ntoskrnl.exe').read_bytes();p=d.pefile.PE(data=old);q=d.pefile.PE(data=raw);proof=m['v34_native_exchange']
    assert d.sha(raw)==m['output_sha256'] and d.sha(old)==proof['parent_sha256'] and q.verify_checksum();allowed=proof['allowed_delta_file_ranges']
    assert len(raw)==len(old) and all(any(lo<=i<hi for lo,hi in allowed) for i,(x,y) in enumerate(zip(old,raw)) if x!=y)
    previous=json.loads((R/'installer-v32/ntoskrnl.exe.manifest.json').read_text())
    identity_ranges=[(x['rva'],x['rva']+x['size']) for x in m.get('v34_driver_identities',{}).get('patches',[])]
    before=p.get_data(previous['shim_rva'],previous['shim_size']);after=q.get_data(previous['shim_rva'],previous['shim_size'])
    assert all(a==b or any(lo<=previous['shim_rva']+n<hi for lo,hi in identity_ranges) for n,(a,b) in enumerate(zip(before,after)))
    assert m['stats_rva']==previous['stats_rva'] and m['relocation_rva']==previous['relocation_rva'];cases=0
    for base in (0x80400000,0xf1400000):
        for family,cpus in ((3,1),(4,1),(6,1),(3,2),(3,0)):
            a.selector(raw,m['direct_privileged_backend'],base,family,cpus);cases+=1
        a.selector(raw,m['direct_privileged_backend'],base,3,1,True);cases+=1
    rows=[]
    for n,plan in enumerate(proof['selected']):
        x=copy.deepcopy(plan);x.update(op='cmpxchg',source_register='edx',memory=dict(base='ecx',index='',scale=1,displacement=0))
        for seed in range(16):t.trial(raw,x,0x80400000 if seed%2 else 0xf1400000,seed);cases+=1
        for cold in ('pde_missing','pte_missing','readonly','cow','prototype','large','mmio','outside','cache','tf','cross_page','low'):
            t.trial(raw,x,0x80400000,1,cold);cases+=1
        t.trial(raw,x,0x80400000,1,'selfmap',target_ea=0xc0001140);cases+=1
        decoded=list(d.MD.disasm(bytes.fromhex(plan['thunk_bytes']),plan['thunk_rva']))
        assert sum(i.mnemonic=='xchg' and 'ptr [edi]' in i.op_str for i in decoded)==1
        assert not any(i.mnemonic.removeprefix('lock ') in ('xadd','cmpxchg','bswap','cpuid','sti') for i in decoded)
        rows.append(dict(rva=plan['rva'],passed=True))
        if n%25==0:print('Kernel exchange loops',n+1,'PASS',flush=True)
    result=dict(status='PASS',cases=cases,sites=len(rows),results=rows,kernel_sha256=d.sha(raw),delta=proof,
        scope='GPRs/flags/IF, one atomic write, matching/nonmatching initial comparand, rebasing, page/COW/cache/MMIO admission and exact original cold PC/state; PTE model, not live boot',vm_modified=False)
    (R/'reports/iteration34-kernel-exchange-tests.json').write_text(json.dumps(result,indent=2)+'\n');print(cases,'kernel PASS',flush=True)
if __name__=='__main__':main()
