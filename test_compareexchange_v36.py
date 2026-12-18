"""Execute both dispatchers and final-PE CAS handlers, including rejection paths.

Retired instruction counts concern dispatch only. They are not 386 cycles,
elapsed-time benchmarks, installation forecasts or a proof of a live boot.
"""
import collections, json, random, sys
from pathlib import Path
import direct_386_backend as d
from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE
from unicorn.x86_const import *

R=d.R; O=R/'installer-v36'; BASE=0x80400000
# Reuse the existing independent native-instruction oracle without running its
# top-level historical build loop. v32 and v36 have identical handler semantics.
sys.argv=[__file__,'--iteration=32']
ns={'__file__':str(R/'test_kernel_386.py')}
source=(R/'test_kernel_386.py').read_text().split('results=[]')[0]
# The historical "low_address" fixture used 0x70000040 to reject a kernel
# operand. That address is valid in Ring 3; use an actually low user address.
needle="0x70000040 if guard=='low_address'"
assert source.count(needle)==1
source=source.replace(needle,"(0x40 if user else 0x70000040) if guard=='low_address'")
exec(compile(source,str(R/'test_kernel_386.py'),'exec'),ns)
trial=ns['trial']


def router(raw, meta, m):
    p=d.pefile.PE(data=raw)
    root=meta['old_root_rva']; leaves=set(); comparisons=0
    for i in d.MD.disasm(p.get_data(root,40000),root):
        if i.mnemonic not in ('cmp','je','jb','jmp'):break
        if i.mnemonic=='cmp':comparisons+=1
        if i.mnemonic=='je':leaves.add(BASE+i.operands[0].imm)
    assert comparisons==1358 and len(leaves)==1358
    prefix=list(d.MD.disasm(p.get_data(m['shim_rva'],90),m['shim_rva']))
    leaves.add(BASE+next(i.operands[0].imm for i in prefix if i.mnemonic=='jne'))
    u=Uc(UC_ARCH_X86,UC_MODE_32)
    # Kernel section/file alignment is 0x40 in these exact images; verify the
    # memory view used by the pre-existing tests before using it as an oracle.
    assert p.OPTIONAL_HEADER.SectionAlignment==p.OPTIONAL_HEADER.FileAlignment==0x40
    u.mem_map(BASE,d.align(len(raw),4096));u.mem_write(BASE,raw)
    state={'count':0,'end':None}
    def hook(cpu,at,size,_):
        if at in leaves:state['end']=at;cpu.emu_stop()
        else:state['count']+=1
    u.hook_add(UC_HOOK_CODE,hook)
    def run(ip,flags):
        initial={r:random.Random(j+39).getrandbits(32) for j,r in enumerate(ns['REGS'])}
        initial['eax']=ip
        for reg,value in initial.items():u.reg_write(ns['REGS'][reg],value)
        u.reg_write(UC_X86_REG_EFLAGS,flags)
        state.update(count=0,end=None)
        u.emu_start(BASE+meta['dispatch_branch_rva'],BASE+len(raw),count=100)
        assert state['end'] is not None,(hex(ip),hex(u.reg_read(UC_X86_REG_EIP)))
        return (state['end'],tuple(u.reg_read(r) for r in ns['REGS'].values()),u.reg_read(UC_X86_REG_EFLAGS)),state['count']
    return run


def main():
    result=[];count=0
    for name in ('ntoskrnl.exe','ntkrnlmp.exe'):
        m=json.loads((O/(name+'.manifest.json')).read_text());meta=m['v36_compareexchange_dispatch']
        raw=(O/name).read_bytes();old=Path(meta['parent_path']).read_bytes()
        assert d.sha(raw)==m['output_sha256'] and d.sha(old)==meta['parent_sha256']
        before=router(old,meta,m);after=router(raw,meta,m)
        users=[x for x in m['items'] if x.get('domain')=='user']
        ips={x['preferred_base']+x['rva'] for x in users}
        probes=sorted({(ip+delta)&0xffffffff for ip in ips for delta in (-1,0,1)}|{0,1,0x7fff0000,0x80000000,0xffffffff})
        saved={};routing=0;overhead=collections.Counter()
        for ip in probes:
            for flags in (2,0xed7):
                a,na=before(ip,flags);b,nb=after(ip,flags)
                assert a==b,(name,hex(ip),a,b)
                routing+=1
                if ip in ips:overhead[nb-na]+=1
                if ip in (0x7c57b608,0x7c57b609):saved[hex(ip)]=dict(parent_instructions=na,new_instructions=nb,saved=na-nb)
        print(name,'routing PASS',routing,'counts',saved,flush=True)
        p=d.pefile.PE(data=raw);ex={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
        execution=0
        # Every user-site binary/alias goes through the changed branch, so each
        # is executed on both success and failure seeds against native x86.
        for n,item in enumerate(users):
            if item['op']=='native_ud_alias':continue
            for seed in (0,1):trial(m,raw,ex,item,seed);execution+=1
        cas=[x for x in users if x['preferred_base']+x['rva'] in (0x7c57b608,0x7c57b609)]
        assert len(cas)==2
        for item in cas:
            for seed in range(256):trial(m,raw,ex,item,seed);execution+=1
            for guard in ('cpu','smp','bytes','pde_missing','pte_missing','cow','readonly','large','vga','outside_ram','cross_page','low_address','fetch_missing','fetch_supervisor','moved_user_base'):
                for seed in (0,1,6,7):trial(m,raw,ex,item,seed,guard);execution+=1
            for target in (0x11000041,0x11000ffc):
                for seed in range(8):trial(m,raw,ex,item,seed,target_ea=target);execution+=1
        # The kernel/driver routes do not use the modified branch. Exercise all
        # operation/domain shapes nevertheless and their family/SMP rejection.
        samples={}
        for item in m['items']:
            dom=item.get('domain','kernel')
            if dom!='user' and item['op']!='native_ud_alias':samples.setdefault((dom,item['op'],'memory' in item),item)
        for item in samples.values():
            for guard in (None,'cpu','smp'):
                for seed in (0,1):trial(m,raw,ex,item,seed,guard);execution+=1
        result.append(dict(name=name,sha256=d.sha(raw),routing_equivalence_cases=routing,
                           final_pe_execution_cases=execution,dispatch_counts=saved,
                           dispatch_instruction_delta_histogram=dict(overhead)))
        count+=routing+execution
        print(name,routing,'routing comparisons,',execution,'native-oracle cases; counts',saved,flush=True)
    report=dict(status='PASS',cases=count,kernels=result,
                routing_state_compared='destination, all GPRs, full EFLAGS',
                native_oracle_compared='trap-frame GPRs/EIP/flags, memory, write cycle with IF clear, rejection/fault routing',
                limits=['No 386 cycle or wall-clock benchmark','No live VM boot','Other user #UD sites incur five additional dispatch instructions; code/fault checks are unchanged'])
    (R/'reports/iteration36-compareexchange-tests.json').write_text(json.dumps(report,indent=2)+'\n')
    manifest=json.loads((O/'compareexchange.json').read_text());manifest['status']='OFFLINE_TESTED';manifest['tests']=str(R/'reports/iteration36-compareexchange-tests.json')
    (O/'compareexchange.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print('PASS',count,flush=True)


if __name__=='__main__':main()
