"""Execute DLL startup selectors and native replacement sites, including CPL3.

NtProtect calls are modeled with real Unicorn code-page permission changes.
Native sites run through IRETD into Ring 3; write-protection faults are compared
at the original instruction address. No IRQ masking is used by the product.
"""
import json,struct,collections,random
from pathlib import Path
import direct_386_backend as d
import test_direct_386_backend as t
from unicorn import *
from unicorn.x86_const import *
R=d.R;O=R/'installer-v33';manifest=json.loads((O/'user-native-atomics.json').read_text());NT=manifest['ntdll_selection']
NT_RAW=Path(NT['path']).read_bytes();assert d.sha(NT_RAW)==NT['sha256']
STACK=0x73008000;KSTACK=0x93008000;GDT=0x92000000;BOOT=0x94000000;TEB=0x7ffde000;PEB=0x7ffdf000

def ring3(u,mapping,ip,values,flags):
    mapping(GDT,4096);mapping(BOOT,4096);mapping(KSTACK-8192,16384)
    for at,value in {8:0x00cf9a000000ffff,16:0x00cf92000000ffff,24:0x00cffa000000ffff,32:0x00cff2000000ffff}.items():u.mem_write(GDT+at,struct.pack('<Q',value))
    # User FS points to the real test TEB; no privileged instruction in the DLL.
    low=(0xffff|(TEB&0xffff)<<16);high=((TEB>>16)&0xff)|(0xf2<<8)|(0xf<<16)|(0xc<<20)|(TEB&0xff000000)
    u.mem_write(GDT+56,struct.pack('<II',low,high));u.reg_write(UC_X86_REG_GDTR,(0,GDT,4095,0))
    for reg,val in ((UC_X86_REG_CS,8),(UC_X86_REG_SS,16),(UC_X86_REG_DS,0x23),(UC_X86_REG_ES,0x23),(UC_X86_REG_FS,0x3b)):u.reg_write(reg,val)
    for n,r in t.REGS.items():u.reg_write(r,values[n])
    u.reg_write(UC_X86_REG_ESP,KSTACK)
    code=d.asm(f'push 0x23; push {values["esp"]}; push {flags}; push 0x1b; push {ip}; iretd',BOOT)
    u.mem_write(BOOT,code);return BOOT

def selection(row,base,mode=3,cpus=1,failure=None,corrupt=None,cpl3=False,bad_identity=False):
    raw=Path(row['path']).read_bytes();image=t.loaded(raw,base);nb=NT['original_base'];ntimage=t.loaded(NT_RAW,nb)
    u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u);mapping(base,len(image));u.mem_write(base,image);mapping(nb,len(ntimage));u.mem_write(nb,ntimage)
    mapping(STACK-8192,16384);mapping(0,4096);mapping(PEB,4096);mapping(TEB,4096)
    t.put(u,0x30,PEB);t.put(u,TEB+0x30,PEB);t.put(u,PEB+0x64,cpus);t.put(u,nb+NT['mode_rva'],mode)
    t.put(u,base+row['ntprotect_iat'],nb+NT['ntprotect_rva'])
    if bad_identity:
        p=d.pefile.PE(data=NT_RAW);t.put(u,nb+p.DOS_HEADER.e_lfanew+0x58,p.OPTIONAL_HEADER.CheckSum^1)
    chosen=row['selected'][0]
    if corrupt=='opcode':u.mem_write(base+chosen['rva'],b'\xcc')
    if corrupt=='proof':u.mem_write(base+chosen['extra_guards'][0]['rva'],b'\xcc')
    before=bytes(u.mem_read(base,len(image)));expected=bytearray(before)
    pages=sorted({x['rva']&~4095 for x in row['selected']});calls=[];source_writes=[]
    for page in pages:u.mem_protect(base+page,4096,UC_PROT_READ|UC_PROT_EXEC)
    flags=0xed7;values={n:(0x12345678*(j+1))&0xffffffff for j,n in enumerate(t.REGS)};values['esp']=STACK
    for n,r in t.REGS.items():u.reg_write(r,values[n])
    u.reg_write(UC_X86_REG_EFLAGS,flags)
    def code(cpu,at,size,unused):
        if at==nb+NT['ntprotect_rva']:
            sp=cpu.reg_read(UC_X86_REG_ESP);proc,ptr,szptr,prot,oldptr=[t.get(cpu,sp+4+j*4) for j in range(5)]
            address=t.get(cpu,ptr);assert proc==0xffffffff and t.get(cpu,szptr)==4096 and address-base in pages
            first=address-base==pages[0];seen=[x for x in calls if x['page']==address]
            fail=first and ((failure=='initial' and not seen) or (failure=='restore' and len(seen)==1))
            oldprot=0x20 if not seen else 0x40;t.put(cpu,oldptr,oldprot)
            if not fail:cpu.mem_protect(address,4096,UC_PROT_READ|UC_PROT_EXEC|(UC_PROT_WRITE if prot==0x40 else 0))
            calls.append(dict(page=address,protection=prot,status=0xc000000d if fail else 0))
            cpu.reg_write(UC_X86_REG_EAX,0xc000000d if fail else 0);cpu.reg_write(UC_X86_REG_ESP,sp+24);cpu.reg_write(UC_X86_REG_EIP,t.get(cpu,sp))
    def writes(cpu,access,at,size,value,unused):
        if base<=at<base+len(image) and any((at-base)&~4095==page for page in pages):source_writes.append((at-base,size,value))
    u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_WRITE,writes)
    start=base+row['entry_rva']
    if cpl3:start=ring3(u,mapping,start,values,flags)
    u.emu_start(start,base+row['original_entry_rva'],count=300000)
    assert u.reg_read(UC_X86_REG_EIP)==base+row['original_entry_rva']
    assert {n:u.reg_read(r) for n,r in t.REGS.items()}==values
    assert u.reg_read(UC_X86_REG_EFLAGS)==flags
    if cpl3:assert u.reg_read(UC_X86_REG_CS)==0x1b
    enabled=mode==3 and cpus==1 and not bad_identity
    delta=base-row['original_base'];admitted=[]
    for x in row['selected']:
        good=enabled
        for guard in [x]+x['extra_guards']:
            wanted=bytearray.fromhex(guard['window_bytes'])
            for at in guard['relocations']:
                off=at-guard['rva'];struct.pack_into('<I',wanted,off,(int.from_bytes(wanted[off:off+4],'little')+delta)&0xffffffff)
            good &= before[guard['rva']:guard['rva']+len(wanted)]==bytes(wanted)
        if failure and x['rva']&~4095==pages[0]:good=False
        if good:expected[x['patch_rva']:x['patch_rva']+2]=struct.pack('<H',x['new_word'])
        admitted.append(good)
    for page in pages:assert bytes(u.mem_read(base+page,4096))==bytes(expected[page:page+4096]),(row['module'],mode,cpus,failure,corrupt,hex(page))
    assert all(size==2 and any(at==x['patch_rva'] for x in row['selected']) for at,size,value in source_writes)
    assert bool(calls)==enabled
    oldcalls=len(calls)
    # A later DLL_THREAD_ATTACH must not repeat selection/protection.
    for n,r in t.REGS.items():u.reg_write(r,values[n])
    u.reg_write(UC_X86_REG_EFLAGS,flags);start=base+row['entry_rva']
    # The first invocation already returned in CPL3; re-enter directly rather
    # than attempting an illegal user-to-kernel segment transition in the test.
    u.emu_start(start,base+row['original_entry_rva'],count=300000);assert len(calls)==oldcalls

def native(row,plan,base,seed,patched,readonly=False):
    raw=Path(row['path']).read_bytes();image=t.loaded(raw,base);u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u)
    mapping(base,len(image));u.mem_write(base,image);mapping(STACK-8192,16384);mapping(TEB,4096);mapping(PEB,4096)
    values={n:(0x13572468*(j+1))&0xffffffff for j,n in enumerate(t.REGS)};values.update(esp=STACK,ebp=STACK+0x100)
    edge=(0,1,0x7fffffff,0x80000000,0xffffffff,0x12345678,0xff,0xffffff00)
    values[plan['source_register']]=edge[seed%8];mem=plan['memory'];target=0x45000140
    if mem['index'] and mem['index']!='esp':values[mem['index']]=0
    disp=mem['disp'];ins=next(d.MD.disasm(bytes.fromhex(plan['window_bytes']),plan['rva']))
    if plan['rva']+ins.disp_offset in plan['relocations']:disp=(disp+base-row['original_base'])&0xffffffff
    if mem['base'] and mem['base']!='esp':values[mem['base']]=(target-disp-(values[mem['index']]*mem['scale'] if mem['index'] else 0))&0xffffffff
    ea=(disp+(values[mem['base']] if mem['base'] else 0)+(values[mem['index']]*mem['scale'] if mem['index'] else 0))&0xffffffff
    assert ea&4095<=4092;mapping(ea,4);t.put(u,ea,edge[(seed+3)%8])
    if patched:u.mem_write(base+plan['patch_rva'],struct.pack('<H',plan['new_word']))
    if readonly:u.mem_protect(ea&~4095,4096,UC_PROT_READ)
    flags=(2,0x202,0xcd7,0x8d7)[seed%4];stop={base+at+len(bytes.fromhex(next(x['bytes'] for x in plan['proof']['instructions'] if x['rva']==at))) for at in plan['proof']['kill_rvas']}
    seen=[];fault=[];writes=[]
    def code(cpu,at,size,unused):
        if at in stop:seen.append(at);cpu.emu_stop()
    def invalid(cpu,access,at,size,value,unused):fault.append((access,at,cpu.reg_read(UC_X86_REG_EIP)));return False
    u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_INVALID,invalid)
    u.hook_add(UC_HOOK_MEM_WRITE,lambda cpu,access,at,size,value,unused:writes.append((at,size,value&0xffffffff)) if at==ea else None)
    start=ring3(u,mapping,base+plan['rva'],values,flags)
    try:u.emu_start(start,0,count=500)
    except UcError:
        assert readonly and fault,fault
    assert u.reg_read(UC_X86_REG_CS)==0x1b
    if readonly:assert fault and fault[0][2]==base+plan['rva'] and not seen
    else:assert seen and not fault
    return dict(regs={n:u.reg_read(r) for n,r in t.REGS.items()},flags=u.reg_read(UC_X86_REG_EFLAGS),data=bytes(u.mem_read(ea,4)).hex(),fault=fault,writes=writes)

def main():
    cases=0;rows=[]
    for row in manifest['modules']:
        raw=Path(row['path']).read_bytes();assert d.sha(raw)==row['sha256'];count=0
        for base in (row['original_base'],0x52000000):
            for mode,cpus in ((3,1),(4,1),(6,1),(0,1),(3,2),(3,0)):
                selection(row,base,mode,cpus);count+=1
            for failure in ('initial','restore'):
                for corrupt in (None,'opcode','proof'):selection(row,base,failure=failure,corrupt=corrupt);count+=1
            selection(row,base,corrupt='opcode');selection(row,base,corrupt='proof');selection(row,base,bad_identity=True);count+=3
        for mode in (3,4):selection(row,row['original_base'],mode=mode,cpl3=True);count+=1
        for n,plan in enumerate(row['selected']):
            for seed in range(16):
                base=row['original_base'] if seed%2 else 0x52000000
                assert native(row,plan,base,seed,False)==native(row,plan,base,seed,True),(row['module'],hex(plan['rva']),seed)
                count+=1
            for seed in (0,7):
                assert native(row,plan,row['original_base'],seed,False,True)==native(row,plan,row['original_base'],seed,True,True),(row['module'],hex(plan['rva']),'fault')
                count+=1
            if n%25==0:print(row['module'],'native sites checked',n+1,flush=True)
        cases+=count;rows.append(dict(module=row['module'],sha256=row['sha256'],sites=len(row['selected']),cases=count,passed=True));print(row['module'],count,'PASS',flush=True)
    report=dict(status='PASS',cases=cases,modules=rows,scope='Real CPL3 native instruction execution and write-protection fault address; startup permission syscalls modeled; no CLI/STI; CPU3 selector and native CPU4+ paths',
       live_boot_tested=False,vm_modified=False)
    (R/'reports/iteration33-user-native-tests.json').write_text(json.dumps(report,indent=2)+'\n');print(cases,'PASS',flush=True)
if __name__=='__main__':main()
