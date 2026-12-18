"""Final PE selectors and exact old/new native memory/fault contracts in CPL3."""
import json,copy,collections,struct,random,functools
from pathlib import Path
import direct_386_backend as d
import test_direct_386_backend as t
from test_interlocked_v34 import selector
from test_user_atomics_v35 import call_trial
from test_user_native_atomics_v33 import ring3,STACK,GDT,TEB,PEB
from unicorn import *
from unicorn.x86_const import *
R=d.R;O=R/'installer-v42';REPORT=R/'reports/encodings-v42'
EDGE=(0,1,2,0xf,0x10,0x7fffffff,0x80000000,0xffffffff,0x12345678)

@functools.lru_cache(maxsize=16)
def module_image(path,base):return t.loaded(Path(path).read_bytes(),base)

def trial(row,update,base,seed,new,scenario='normal',offset=0x140,nonflat=False,up=False):
    image=module_image(row['path'],base);u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u)
    mapping(base,len(image));u.mem_write(base,image);mapping(STACK-8192,16384);mapping(TEB,4096);mapping(PEB,4096)
    code=bytes.fromhex(update['new_native_bytes' if new else 'old_native_bytes']);at=base+update['rva'];u.mem_write(at,code)
    function=update['kind'].startswith('XCHG_');segment_base=0x10000000 if nonflat else 0;logical=0x15000000+offset;target=logical+segment_base
    if function and up:u.mem_write(at+10,b'\x90')
    values={n:random.Random(seed+97*j).getrandbits(32) for j,n in enumerate(t.REGS)};values.update(esp=STACK,ecx=logical,eax=EDGE[seed%len(EDGE)])
    sentinel=0x46000000;mapping(sentinel,4096)
    if function:t.put(u,STACK,sentinel);t.put(u,STACK+4,logical);t.put(u,STACK+8,EDGE[(seed+3)%len(EDGE)])
    else:sentinel=at+len(code)
    pages=sorted({target&~4095,(target+3)&~4095});old=EDGE[(seed//3)%len(EDGE)]
    if scenario!='unmapped':
        for page in pages:mapping(page,4096)
        u.mem_write(target,old.to_bytes(4,'little'))
        if scenario in ('readonly','cow','second_readonly','second_cow'):
            chosen=pages[-1] if scenario.startswith('second_') else pages[0];u.mem_protect(chosen,4096,UC_PROT_READ)
    flags=(0x202,0xed7,2,0xcd7)[seed%4];fault=[];writes=[];cow=[];stopped=[];fetches=[]
    def hook(cpu,pc,n,_):
        fetches.append((pc,n))
        if pc==sentinel:stopped.append(True);cpu.emu_stop()
    def bad(cpu,kind,address,n,value,_):
        state=dict(kind=kind,address=address,size=n,eip=cpu.reg_read(UC_X86_REG_EIP),regs={name:cpu.reg_read(reg) for name,reg in t.REGS.items()},flags=cpu.reg_read(UC_X86_REG_EFLAGS))
        if scenario in ('cow','second_cow') and kind==UC_MEM_WRITE_PROT:
            # Model the OS remapping a private writable page after the same
            # architectural write fault. Shared backing remains snapshotted.
            page=address&~4095;shared=bytes(cpu.mem_read(page,4096));cpu.mem_protect(page,4096,UC_PROT_ALL);cow.append(dict(state=state,shared_before=d.sha(shared)));return True
        fault.append(state);return False
    u.hook_add(UC_HOOK_CODE,hook);u.hook_add(UC_HOOK_MEM_INVALID,bad)
    u.hook_add(UC_HOOK_MEM_WRITE,lambda cpu,kind,address,n,value,_:writes.append((address,n,value&0xffffffff)) if target<=address<target+4 else None)
    start=ring3(u,mapping,at,values,flags)
    if nonflat:
        # Distinct DS and SS bases catch accidental changes of default segment.
        q=segment_base;lo=0xffff|(q&0xffff)<<16;hi=((q>>16)&255)|(0xf2<<8)|(0xf<<16)|(0xc<<20)|(q&0xff000000)
        u.mem_write(GDT+40,struct.pack('<II',lo,hi));u.reg_write(UC_X86_REG_DS,0x2b)
    try:u.emu_start(start,0x49000000,count=100)
    except UcError:assert fault,(row['module'],update,scenario)
    assert u.reg_read(UC_X86_REG_CS)==0x1b
    if scenario in ('unmapped','readonly','second_readonly'):assert fault and not stopped
    else:assert stopped and not fault
    return dict(regs={n:u.reg_read(reg) for n,reg in t.REGS.items()},flags=u.reg_read(UC_X86_REG_EFLAGS),eip=u.reg_read(UC_X86_REG_EIP),
        data=bytes(u.mem_read(target,4)).hex() if scenario!='unmapped' else None,fault=fault,cow=cow,writes=writes,
        DS=u.reg_read(UC_X86_REG_DS),SS=u.reg_read(UC_X86_REG_SS))

def main():
    manifest=json.loads((O/'encodings.json').read_text());assert manifest['status']=='BUILT_NOT_TESTED';REPORT.mkdir(exist_ok=True);counts=collections.Counter()
    for row in manifest['modules']:
        assert d.sha(Path(row['path']).read_bytes())==row['sha256'];assert d.sha(Path(row['source_path']).read_bytes())==row['source_sha256']
        for base in (row['original_base'],0x52000000):
            for family,cpus in ((3,1),(4,1),(5,1),(6,1),(3,2),(3,0)):
                selector(row,base,family,cpus);counts['selector_CPU_family_UP_and_relocation']+=1
            for fail in ('initial','restore'):
                for corrupt in (None,'opcode','proof'):selector(row,base,failure=fail,corrupt=corrupt);counts['protection_failures_and_rollback']+=1
            for corrupt in ('opcode','proof'):
                selector(row,base,corrupt=corrupt);counts['opcode_and_proof_guard']+=1
            selector(row,base,bad_identity=True);counts['NTDLL_exact_identity']+=1
            if any(x.get('import_guards') for x in row['selected']):
                for corrupt in ('import','implementation'):selector(row,base,corrupt=corrupt);counts['preserved_dynamic_import_guard']+=1
            selector(row,base,loader_prefix=True);counts['loader_prefix_slot']+=1
        for update in row['updates']:
            for seed in range(48):
                base=row['original_base'] if seed%2 else 0x52000000
                for nonflat in (False,True):
                    for offset in (0x140,0xffc,0xffd,0xffe,0xfff):
                        assert trial(row,update,base,seed,False,offset=offset,nonflat=nonflat)==trial(row,update,base,seed,True,offset=offset,nonflat=nonflat),(row['module'],hex(update['rva']),seed,offset,nonflat)
                        counts['complete_GPR_flags_segment_atomic_memory']+=1
            for scenario in ('unmapped','readonly','second_readonly','cow','second_cow'):
                for nonflat in (False,True):
                    for offset in (0x140,0xfff):
                        assert trial(row,update,row['original_base'],7,False,scenario,offset,nonflat)==trial(row,update,row['original_base'],7,True,scenario,offset,nonflat),(row['module'],hex(update['rva']),scenario,offset,nonflat)
                        counts['fault_EIP_GPR_flags_permissions_COW_and_page_boundary']+=1
            if update['kind'].startswith('XCHG_'):
                for seed in range(24):
                    assert trial(row,update,row['original_base'],seed,False,up=True)==trial(row,update,row['original_base'],seed,True,up=True);counts['KERNEL32_UP_loader_slot_and_RET_PC']+=1
        # Helpers and all their IAT/code-hook relay paths remain byte-for-byte;
        # exercise each retained imported site from the actual new PE as well.
        for plan in row['selected']:
            if plan['kind']=='imported_atomic_discarded':
                for seed in range(8):
                    assert call_trial(row,plan,row['original_base'],seed,False)==call_trial(row,plan,row['original_base'],seed,True);counts['retained_imported_call_contract']+=1
                for hook in ('iat','code','null'):
                    assert call_trial(row,plan,row['original_base'],1,False,hook)==call_trial(row,plan,row['original_base'],1,True,hook);counts['retained_late_hook_relay']+=1
        print(row['module'],'PASS cumulative',sum(counts.values()),flush=True)
    result=dict(status='PASS',cases=dict(counts),total=sum(counts.values()),images=len(manifest['modules']),sites=manifest['sites'],
        scope='Final PE entry selectors and CPL3 execution: native variants at preferred/rebased addresses, distinct DS/SS, full registers/flags, precise synchronous operand-fault EIP, page crossings, R/O pages and modeled COW retry; retained imports/hooks/rollback',
        COW_is_OS_fault_remap_model=True,atomicity_uses_same_single_LOCK_or_implicit_LOCK_instruction=True,Windows_boot_tested=False,visible_windows=False)
    (REPORT/'tests.json').write_text(json.dumps(result,indent=2)+'\n');manifest['status']='OFFLINE_TESTED';manifest['tests']=str(REPORT/'tests.json');(O/'encodings.json').write_text(json.dumps(manifest,indent=2)+'\n');print('TOTAL',result['total'],'PASS',flush=True)

if __name__=='__main__':main()
