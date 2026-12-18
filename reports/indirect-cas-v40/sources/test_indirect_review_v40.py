"""CFG negative controls plus exact MRXSMB constant-loop semantic prototype."""
import json,collections,random,types
from pathlib import Path
import direct_386_backend as d
import test_direct_386_backend as t
import resolve_indirect_cas_v40 as analysis
import test_fltmgr_bts_v38 as paging
from unicorn import *
from unicorn.x86_const import *

R=d.R;O=R/'reports/indirect-cas-v40';ROOT=0x1000;CAS=0x10003000;OTHER=0x10003004


def cfg_controls():
    cases=[
        ('loop fixed point','mov esi,[0x10003000]; again: test eax,eax; jz call_it; dec eax; jmp again; call_it: call esi; ret',True),
        ('merged foreign import','test eax,eax; jz second; mov esi,[0x10003000]; jmp invoke; second: mov esi,[0x10003004]; invoke: call esi; ret',False),
        ('undefined reaching path','test eax,eax; jz invoke; mov esi,[0x10003000]; invoke: call esi; ret',False),
        ('callee-saved ABI and alias','mov ebx,[0x10003000]; call 0x5000; mov esi,ebx; call esi; ret',True),
        ('volatile across call','mov eax,[0x10003000]; call 0x5000; mov esi,eax; call esi; ret',False),
        ('loop redefines target','mov esi,[0x10003000]; again: test eax,eax; jz invoke; mov esi,[0x10003004]; dec eax; jmp again; invoke: call esi; ret',False)]
    results=[]
    for name,source,expected in cases:
        code=d.asm(source,ROOT)
        imports=[types.SimpleNamespace(dll=b'kernel32.dll',imports=[types.SimpleNamespace(address=CAS,name=b'InterlockedCompareExchange'),types.SimpleNamespace(address=OTHER,name=b'Sleep')])]
        class Fixture:
            DIRECTORY_ENTRY_IMPORT=imports
            OPTIONAL_HEADER=types.SimpleNamespace(ImageBase=0x10000000)
            def get_data(self,at,n):return code[at-ROOT:at-ROOT+n] if ROOT<=at<ROOT+len(code) else b''
            def get_section_by_rva(self,at):return types.SimpleNamespace(Characteristics=0x20000000) if ROOT<=at<ROOT+len(code) else None
        p=Fixture();ins,edges,unknown,bad=analysis.graph(p,ROOT);states,defs,bounded=analysis.propagate(p,ROOT,ins,edges)
        at=next(at for at,i in ins.items() if i.mnemonic=='call' and i.op_str=='esi');values=states[at]['esi']
        exact=values==frozenset([('import','kernel32.dll','InterlockedCompareExchange')]);assert exact==expected and not bounded and not bad,name
        results.append(dict(name=name,expected_single_CAS=expected,values=sorted(values)))
    # Bytes following RET are deliberately decodable as a fake load/branch;
    # they must not introduce an unknown predecessor into a rooted function.
    return results


def constant_loop(raw,base,k,kbase,seed,runtime,replace):
    u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u);S=0x93008100;DATA=0x81000140;STUB=0x62000000;DONE=base+0x4085
    for at,binary in ((base,raw),(kbase,Path(k['path']).read_bytes())):
        loaded=t.loaded(binary,at);mapping(at,len(loaded));u.mem_write(at,loaded)
    for at,n in ((0,4096),(S-8192,16384),(DATA,4096),(STUB,4096)):mapping(at,n)
    u.mem_write(0x138,b'\x03');paging.tables(u,mapping,DATA)
    for at in range((S-4096)&~4095,(S+4096)&~4095,4096):paging.tables(u,mapping,at)
    if runtime:u.mem_write(kbase+k['cas_rva'],bytes.fromhex(k['cas_variants'][1]))
    rng=random.Random(seed);olds=(0,1,0xdddddddd,0xcccccccc,0xffffffff,0x80000000,0x7fffffff,0x12345678)
    old=olds[seed%len(olds)] if seed<16 else rng.getrandbits(32);t.put(u,DATA,old)
    values={reg:rng.getrandbits(32) for reg in t.REGS};values.update(esp=S,ebp=kbase+k['cas_rva'],edi=DATA)
    for reg,val in values.items():u.reg_write(t.REGS[reg],val)
    flags=(0x202,0xed7)[seed%2];u.reg_write(UC_X86_REG_EFLAGS,flags)
    source='mov esi,0xdddddddd; mov eax,esi; xchg dword ptr [edi],eax; mov eax,esi; mov ebx,esi; mov edx,esi; mov ecx,edi; cmp ebx,esi; jmp '+str(DONE)
    u.mem_write(STUB,d.asm(source,STUB));steps=[0];done=[]
    def hook(cpu,pc,size,_):
        steps[0]+=1
        if pc==DONE:done.append(pc);cpu.emu_stop()
    u.hook_add(UC_HOOK_CODE,hook);u.emu_start(STUB if replace else base+0x4073,DONE+1,count=10000)
    assert done
    return dict(regs={reg:u.reg_read(r) for reg,r in t.REGS.items()},flags=u.reg_read(UC_X86_REG_EFLAGS),memory=t.get(u,DATA),
                eip=u.reg_read(UC_X86_REG_EIP),live_stack=bytes(u.mem_read(S,24)).hex(),steps=steps[0])


def main():
    controls=cfg_controls();review=json.loads((O/'targets.json').read_text());row=next(x for x in review['sites_reviewed'] if x['module']=='mrxsmb.sys')
    raw=Path(row['source']).read_bytes();assert d.sha(raw)==row['sha256']
    kernels=json.loads((R/'installer-v39/fltmgr-native.json').read_text())['accepted_kernels'];cases=0;examples=[]
    for k in kernels:
        for base in (0x10000,0xfc800000):
            for runtime in (False,True):
                for seed in range(24):
                    old=constant_loop(raw,base,k,0x80400000,seed,runtime,False);new=constant_loop(raw,base,k,0x80400000,seed,runtime,True)
                    assert all(old[key]==new[key] for key in ('regs','flags','memory','eip','live_stack')),(k['name'],hex(base),seed,runtime,old,new)
                    cases+=1
                    if seed<2 and base==0x10000:examples.append(dict(kernel=k['name'],runtime=runtime,seed=seed,original_steps=old['steps'],prototype_steps=new['steps']))
    report=dict(status='PASS_SEMANTIC_PROTOTYPE_NOT_APPLIED',CFG_negative_and_positive_controls=len(controls),controls=controls,
        mrxsmb_full_register_normal_semantic_cases=cases,mrxsmb_sha256=row['sha256'],cas_rva=0x407d,
        original_final_EAX_and_EBX_are_constant_not_first_exchange_old_value=True,constant=0xdddddddd,
        instruction_counts_not_cycle_benchmark=examples,
        not_applied_reason='Only four register-only bytes after original PUSH. Out-of-line prototype has not preserved original stack/operand fault PCs or admission behavior.',
        scope='Ordinary RAM, quiescent normal execution only. No claim of exception-placement safety or live 386 performance.',
        vm_modified=False,iso_modified=False)
    (O/'analysis-and-constant-tests.json').write_text(json.dumps(report,indent=2)+'\n')
    print('PASS',len(controls),'CFG controls and',cases,'exact-MRXSMB semantic comparisons; prototype NOT applied',flush=True)


if __name__=='__main__':main()
