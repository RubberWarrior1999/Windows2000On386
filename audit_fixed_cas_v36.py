"""Extend the zero-CAS study to all locally fixed DWORD constants.

Reuses the exact-hash inventory, not a fresh whole-installation byte scan.
Constant discovery is intentionally weaker than whole-loop equivalence.
"""
import ast,collections,csv,json
from pathlib import Path
import direct_386_backend as d
import rewrite_blocks_386 as blocks
import test_direct_386_backend as t
from audit_zero_cas_v36 import desired_constant
from unicorn import *
from unicorn.x86_const import *

R=d.R;O=R/'reports/fixed-cas-v36'


def acpi_counterexample(row,exchange):
    raw=Path(row['source']).read_bytes();assert d.sha(raw)==row['sha256'];p=d.pefile.PE(data=raw)
    base=p.OPTIONAL_HEADER.ImageBase;image=t.loaded(raw,base);u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u)
    mapping(base,len(image));u.mem_write(base,image);stack=0x73008000;target=0x45001040
    mapping(stack-4096,8192);mapping(target,4);t.put(u,target,2)
    native=(R/'expanded/ntoskrnl.exe').read_bytes();np=d.pefile.PE(data=native)
    export=next(x.address for x in np.DIRECTORY_ENTRY_EXPORT.symbols if x.name==b'InterlockedCompareExchange')
    nb=0x80400000;ni=t.loaded(native,nb);mapping(nb,len(ni));u.mem_write(nb,ni)
    helper=0x62000000;mapping(helper,4096)
    u.mem_write(helper,d.asm('mov eax,edx; xchg dword ptr [ecx],eax; ret 4',helper))
    at=0x5978;ins=next(d.MD.disasm(p.get_data(at,6),at));iat=ins.operands[0].mem.disp&0xffffffff
    t.put(u,iat,helper if exchange else nb+export)
    for n,r in t.REGS.items():u.reg_write(r,0x12345678)
    u.reg_write(UC_X86_REG_ESP,stack);u.reg_write(UC_X86_REG_ESI,target-0x28);u.reg_write(UC_X86_REG_EFLAGS,0x202)
    seen=[]
    def hook(cpu,pc,size,_):
        if pc in (base+0x595f,base+0x5983):seen.append(pc-base);cpu.emu_stop()
    u.hook_add(UC_HOOK_CODE,hook);u.emu_start(base+0x5970,base+len(image),count=100)
    assert seen
    return dict(destination_rva=seen[0],registers={n:u.reg_read(r) for n,r in t.REGS.items()},eflags=u.reg_read(UC_X86_REG_EFLAGS),memory=t.get(u,target))


def main():
    O.mkdir(exist_ok=False)
    audit=json.loads((R/'reports/interlocked-v34/audit.json').read_text())
    inline=json.loads((R/'reports/native-atomic-opportunities/loop-review.json').read_text())
    sources={};rows=[];counts=collections.Counter();constants=collections.Counter()
    for row in audit['all_import_images']:
        calls=[c for c in row['calls'] if c['name']=='InterlockedCompareExchange']
        if not calls:continue
        raw=Path(row['source']).read_bytes();assert d.sha(raw)==row['sha256'];p=d.pefile.PE(data=raw)
        sources[row['source']]=row['sha256']
        for call in calls:
            user=call['dll'].lower()=='kernel32.dll';mode='user' if user else 'kernel';counts[mode]+=1
            assert p.get_data(call['rva'],call['size']).hex()==call['bytes']
            for q in call['context']:assert p.get_data(q['rva'],len(bytes.fromhex(q['bytes']))).hex()==q['bytes']
            value,evidence=desired_constant(call['context'],call['rva'],user)
            if value is None:continue
            constants[(mode,value)]+=1
            rows.append(dict(module=row['module'],source=row['source'],sha256=row['sha256'],rva=call['rva'],mode=mode,
                constant=value,constant_hex=f'0x{value:08x}',local_definition_evidence=evidence,context=call['context'],
                retry_windows=call['retry_windows'],applied=False,
                review='Fixed desired value alone does not prove unconditional exchange; predicates, addresses, all paths and effects require review'))
    inline_rows=[]
    for row in inline['loops']:
        expr=row.get('review',{}).get('desired','')
        if not expr.startswith("('const',"):continue
        value=ast.literal_eval(expr)
        assert isinstance(value,tuple) and len(value)==2 and value[0]=='const' and isinstance(value[1],int)
        raw=Path(row['source']).read_bytes();assert d.sha(raw)==row['sha256'];p=d.pefile.PE(data=raw)
        for q in row['instructions']:assert p.get_data(q['rva'],len(bytes.fromhex(q['bytes']))).hex()==q['bytes']
        inline_rows.append(dict(row,local_symbolic_constant=value[1],applied=False,
            review='Symbolic window constant is not an all-path definition proof; ESENT partial-WORD counterexample retained'))
    # Enumerate constants feeding the already-approved, unconditional kernel
    # exchange loops. Their XCHG transformation works for arbitrary EDX; the
    # local constant merely identifies applications of that existing work.
    km=json.loads((R/'installer-v34/ntoskrnl.exe.manifest.json').read_text())
    raw=(R/'expanded/ntoskrnl.exe').read_bytes();assert d.sha(raw)==km['config']['sha'];p=d.pefile.PE(data=raw)
    forward,previous,direct,fixed,rel=blocks.index_image(p);existing=[]
    for plan in km['v34_native_exchange']['selected']:
        context=[];cur=plan['rva']
        for _ in range(14):
            if cur not in previous:break
            cur=previous[cur];n,op,args=forward[cur];context.append(dict(rva=cur,bytes=p.get_data(cur,n).hex(),asm=op+' '+args))
        context.reverse();value,evidence=desired_constant(context,plan['rva'],False)
        if value is None:continue
        existing.append(dict(rva=plan['rva'],constant=value,constant_hex=f'0x{value:08x}',context=context,
            existing_helper_rva=plan['thunk_rva'],applied_in='v34, retained in v35',
            implementation='Family-3 / UP guarded native XCHG for an unconditional CMPXCHG/JNE-self loop'))
    acpi=next(x for x in rows if x['module']=='acpi.sys' and x['rva']==0x5978)
    old=acpi_counterexample(acpi,False);new=acpi_counterexample(acpi,True)
    assert old['memory']==2 and new['memory']==4
    assert {k:v for k,v in old.items() if k!='memory'}=={k:v for k,v in new.items() if k!='memory'}
    classifications={('win32k.sys',0xb2597):'Lock acquisition with wait calls and a state predicate; full writer/value invariant needed before test-and-set',
        ('acpi.sys',0x5978):'State transition 3 -> 4 while advancing a list; not repeated unconditional exchange on one target',
        ('acpi.sys',0x5a85):'State transition 4 -> 1 while advancing a list; zero/other values have separate control paths',
        ('hidclass.sys',0x37ac):'State machine explicitly handles 0, 1 and 2; do not replace conditional initialization by a blind write of 1',
        ('openhci.sys',0x3b6d):'Outer I/O work loop, list mutations and calls; conditional 0 -> 1 gate, not a pure CAS retry',
        ('acpi.sys',0x576f):'CAS(0,0) state query while traversing entries',('acpi.sys',0x59a8):'CAS(0,0) state query on different objects',
        ('acpi.sys',0x95c7):'Desired value varies by path between 0 and 0x80000000',
        ('msafd.dll',0x31e0):'Wait for exactly state 1; actual-PE blind-XCHG counterexample verified',
        ('mswsock.dll',0x9d78):'Revalidates entry identity after CAS failure; actual-PE race counterexample verified'}
    for row in rows:
        if row['retry_windows']:row['review']=classifications[(row['module'],row['rva'])]
    summary=dict(status='REVIEWED_NO_NEW_UNCONDITIONAL_EXCHANGE_PROVED',calls_reviewed=dict(counts),
        source_images_verified=len(sources),source_hashes=sources,fixed_constant_call_candidates=len(rows),
        fixed_constant_histogram=[dict(mode=mode,value=value,hex=f'0x{value:08x}',sites=n) for (mode,value),n in sorted(constants.items())],
        candidates=rows,nearby_backward_edge_candidates=sum(bool(x['retry_windows']) for x in rows),
        inline_retry_windows_reviewed=len(inline['loops']),inline_symbolic_fixed_candidates=inline_rows,
        preexisting_unconditional_exchange_loops=103,preexisting_local_constant_paths=len(existing),
        preexisting_constant_histogram=[dict(value=v,hex=f'0x{v:08x}',sites=n) for v,n in sorted(collections.Counter(x['constant'] for x in existing).items())],
        preexisting_constant_paths=existing,
        actual_pe_nonzero_counterexample=dict(module='acpi.sys',sha256=acpi['sha256'],rva=0x5978,expected=3,desired=4,initial_memory=2,original=old,blind_xchg=new),
        zero_counterexamples=str(R/'reports/zero-cas-v36/review.json'),new_sites_applied=0,
        limitations=['Local basic-block constants can miss distant/merged definitions or explicit stack-slot arguments',
            'A constant on one path is not an invariant over all paths','Static import/call/window coverage does not include all dynamically resolved targets',
            'Preexisting counts describe local constant setup paths, not a claim that every external caller uses that constant'],
        vm_modified=False,iso_modified=False)
    (O/'review.json').write_text(json.dumps(summary,indent=2)+'\n')
    with (O/'offsets.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.writer(f);w.writerow(['module','mode','sha256','rva','desired','backward_windows','applied','review'])
        for x in rows:w.writerow([x['module'],x['mode'],x['sha256'],hex(x['rva']),x['constant_hex'],len(x['retry_windows']),False,x['review']])
    print(json.dumps({k:summary[k] for k in ('calls_reviewed','fixed_constant_call_candidates','nearby_backward_edge_candidates','preexisting_local_constant_paths','preexisting_constant_histogram','new_sites_applied')},indent=2),flush=True)


if __name__=='__main__':main()
