"""Actual-PE experiment for FLTMGR's bit-only function; no binary is emitted.

Preserves normal return/status, callee-saved registers, ECX and defined flags.
The incidental volatile EDX full-word result and internal fault PCs differ.
Consequently this experiment DOES NOT approve an installed/release patch.
"""
import json,random
from pathlib import Path
import direct_386_backend as d
import test_direct_386_backend as t
from unicorn import *
from unicorn.x86_const import *

R=d.R;O=R/'reports/bit-cas-v37';START=0x1953c;PATCH=0x19547;SIZE=20;S=0x73008000;END=0x61000000
inventory=json.loads((R/'reports/interlocked-v34/audit.json').read_text())
ROW=next(x for x in inventory['all_import_images'] if x['module']=='fltmgr.sys')
RAW=Path(ROW['source']).read_bytes();assert d.sha(RAW)==ROW['sha256'];P=d.pefile.PE(data=RAW);BASE=P.OPTIONAL_HEADER.ImageBase
NR=(R/'expanded/ntoskrnl.exe').read_bytes();NP=d.pefile.PE(data=NR)
CAS=next(x.address for x in NP.DIRECTORY_ENTRY_EXPORT.symbols if x.name==b'InterlockedCompareExchange');NB=0x80400000
ORIGINAL=P.get_data(PATCH,SIZE)
assert ORIGINAL.hex()=='8bd05083ca018bcf8bf0ff15cc9301003bf075ec'
CODE=d.asm('mov ecx,edi; lock bts dword ptr [edi],0; setc al; jmp 0x1955b',PATCH)
REPLACEMENT=CODE+b'\x90'*(SIZE-len(CODE));assert len(REPLACEMENT)==SIZE


def run(seed,patched,race=False,fault=None):
    u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u)
    image=t.loaded(RAW,BASE);mapping(BASE,len(image));u.mem_write(BASE,image)
    native=t.loaded(NR,NB);mapping(NB,len(native));u.mem_write(NB,native)
    mapping(S-8192,16384);mapping(END,4096)
    target=0x45000fff if fault in ('cross_missing','cross_readonly') else 0x45000140
    edges=(0,1,2,3,0x80000000,0x80000001,0xfffffffe,0xffffffff)
    rng=random.Random(seed);old=edges[seed%len(edges)];changed=edges[(seed+3)%8]^0x12345000
    if fault!='unmapped':
        if fault=='cross_missing':mapping(target&~4095,4096);u.mem_write(target&~4095,bytes(4096))
        else:mapping(target,4);t.put(u,target,old)
    if fault=='readonly':u.mem_protect(target&~4095,4096,UC_PROT_READ)
    if fault=='cross_readonly':u.mem_protect((target+3)&~4095,4096,UC_PROT_READ)
    call=next(d.MD.disasm(P.get_data(0x19551,6),0x19551))
    iat=call.operands[0].mem.disp&0xffffffff
    t.put(u,iat,NB+CAS)
    if patched:u.mem_write(BASE+PATCH,REPLACEMENT)
    t.put(u,S,END);t.put(u,S+4,target)
    values={n:rng.getrandbits(32) for n in t.REGS};values.update(esp=S,ebp=S+0x100)
    for n,v in values.items():u.reg_write(t.REGS[n],v)
    flags=(0x202,0x647,0xed7,0x602)[seed%4];u.reg_write(UC_X86_REG_EFLAGS,flags)
    steps=[0];invalid=[];injected=[];end=[]
    def code(cpu,pc,size,_):
        if pc==END:end.append(pc);cpu.emu_stop();return
        steps[0]+=1
        trigger=BASE+PATCH+2 if patched else NB+CAS+4
        if race and pc==trigger and not injected:
            t.put(cpu,target,changed);injected.append(pc)
    def bad(cpu,access,address,size,value,_):
        invalid.append(dict(access=access,address=address,size=size,pc=cpu.reg_read(UC_X86_REG_EIP)))
        return False
    u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_INVALID,bad)
    try:u.emu_start(BASE+START,END+1,count=500)
    except UcError:
        assert invalid
    if fault:assert invalid and not end,(fault,patched)
    else:
        assert end and not invalid
        assert bool(injected)==race
        final_old=changed if race else old
        assert u.reg_read(UC_X86_REG_EAX)==(0xc01c000b if final_old&1 else 0)
        assert t.get(u,target)==final_old|1
        for n in ('ebx','esi','edi','ebp'):assert u.reg_read(t.REGS[n])==values[n]
        assert u.reg_read(UC_X86_REG_ESP)==S+8 and u.reg_read(UC_X86_REG_ECX)==target
    value=None if fault in ('unmapped','cross_missing') else t.get(u,target)
    return dict(regs={n:u.reg_read(r) for n,r in t.REGS.items()},flags=u.reg_read(UC_X86_REG_EFLAGS),memory=value,
                steps=steps[0],faults=invalid,returned=bool(end),injected=bool(injected))


def main():
    assert O.exists(),'Run audit first'
    cases=0;edx_differences=0;examples=[];costs=[]
    for race in (False,True):
        for seed in range(64):
            old=run(seed,False,race);new=run(seed,True,race)
            for reg in old['regs']:
                if reg!='edx':assert old['regs'][reg]==new['regs'][reg],(reg,seed,race)
            # AF is undefined after the original TEST too. All other EFLAGS
            # bits, including preserved IF/DF and defined arithmetic bits, match.
            assert old['flags']&~0x10==new['flags']&~0x10
            assert old['memory']==new['memory']
            if old['regs']['edx']!=new['regs']['edx']:
                edx_differences+=1
                if len(examples)<2:examples.append(dict(seed=seed,race=race,original_edx=old['regs']['edx'],candidate_edx=new['regs']['edx']))
            if seed<2:costs.append(dict(race=race,seed=seed,original_instructions=old['steps'],candidate_instructions=new['steps']))
            cases+=1
    faults=[]
    for fault in ('unmapped','readonly','cross_missing','cross_readonly'):
        for seed in (0,1):
            old=run(seed,False,fault=fault);new=run(seed,True,fault=fault)
            assert old['memory']==new['memory']
            assert old['faults'][0]['access']==new['faults'][0]['access']
            faults.append(dict(case=fault,seed=seed,original=old['faults'],candidate=new['faults'],
                               pc_equal=old['faults'][0]['pc']==new['faults'][0]['pc']))
            cases+=1
    result=dict(status='FUNCTION_ABI_PROTOTYPE_PASS_NOT_A_RELEASE_APPROVAL',cases=cases,sha256=ROW['sha256'],source=ROW['source'],
        function_rva=START,cas_rva=0x19551,patch_rva=PATCH,patch_size=SIZE,original_bytes=ORIGINAL.hex(),candidate_bytes=REPLACEMENT.hex(),
        operation='LOCK BTS [EDI],0; SETC AL; existing TEST AL,1 and epilogue',
        retained='EAX status, all callee-saved GPRs, ECX target, SP/cleanup, defined flags and memory result',
        incidental_edx_differences=edx_differences,edx_examples=examples,modeled_fault_cases=faults,instruction_counts_not_cycles=costs,
        release_blockers=['EDX retains an incidental full old/new DWORD in the original; this prototype does not reproduce it',
                         'Caller liveness and exception/debug contexts need a separate proof or a narrower call-site transformation',
                         'Hardware bit-operation access granularity/page-fault behavior requires real 386 validation',
                         'No once-per-load CPU selector or exact driver identity expansion integrated; no PE/ISO emitted'],
        vm_modified=False,iso_modified=False,installed_binaries_modified=False,new_sites_applied=0)
    (O/'fltmgr-bts-prototype-tests.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(status=result['status'],cases=cases,incidental_edx_differences=edx_differences,costs=costs),indent=2),flush=True)


if __name__=='__main__':main()
