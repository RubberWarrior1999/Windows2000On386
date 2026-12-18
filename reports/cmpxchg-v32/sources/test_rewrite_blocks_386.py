"""Independent native execution versus guarded block expansions, including calls.

Models page-table admission explicitly. Tests instruction flags/GPRs, data
writes, exact original CALL return addresses, rebasing, and cold restoration.
"""
import random,struct,json,sys
from types import SimpleNamespace
import rewrite_blocks_386 as b
import direct_386_backend as d
import test_direct_386_backend as t
import dead_xadd_analysis as dead
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.x86_const import *

PREFERRED=0x400000;SITE=0x10000;HELPER=0x300000;STACK=0x93008000;DATA=0x81000140;TARGET=0x95000000
fixtures=[
 ('load','mov eax,[esi+4]; bswap eax'),
 ('two_loads','mov ebx,[edx]; mov esi,[eax]; bswap ebx; bswap esi'),
 ('store','bswap eax; mov [edi+8],eax'),
 ('store_read','bswap eax; mov [edi],eax; mov ecx,[esi]; bswap ecx'),
 ('alias','bswap eax; mov [edi],eax; mov ecx,[edi]'),
 ('pop_ret','mov eax,[esi]; bswap eax; pop ebp; ret 8'),
 ('call','bswap eax; call 0x30000'),
 ('branch','bswap eax; jne 0x10080; mov eax,0'),
 ('shrd','bswap eax; shrd edx,eax,cl'),
 ('partial','bswap ecx; adc ah,dl; movzx ebx,ax'),
 ('flags','bswap eax; sub ecx,ecx; ret'),
 ('relocation','mov eax,0x401234; bswap eax'),
 ('abs_relocation','mov eax,[0x401234]; bswap eax'),
 ('swap_esp','bswap esp; mov eax,ebx; nop'),
 ('native_reg','lock xadd [esi],eax; mov eax,edx'),
 ('native_mem','lock xadd [esi],eax; mov ecx,edi; mov eax,[ecx+8]'),
 ('native_adc','lock xadd [esi],eax; adc ecx,0; mov eax,[edi+8]'),
 ('native_expr','lock xadd [esi],eax; add edi,4; mov eax,[edi+8]'),
 ('native_alias','lock xadd [esi],eax; mov eax,[esi]')]
fixtures += [
 ('xadd_live','lock xadd [esi],eax; bswap eax'),
 ('xadd_unlocked','xadd [esi],edx; mov ecx,edx'),
 ('cmp_success','lock cmpxchg [esi],edx; bswap eax'),
 ('cmp_failure','cmpxchg [esi],ecx; jne 0x10080'),
 ('xadd_flags','lock xadd [esi],edx; adc eax,0'),
 ('cmp_alias','lock cmpxchg [esi],edx; mov eax,[esi]')]
fixtures += [
 ('memory_cmp','bswap eax; cmp dword ptr [edi],eax; nop'),
 ('memory_test','bswap ecx; test byte ptr [esi],0x80'),
 ('cmp_follow_read','cmpxchg dword ptr [ecx],edx; cmp dword ptr [ebp-4],eax')]

def run(name,text,base,seed,guard=None):
    original=d.asm(text,SITE);p=SimpleNamespace(OPTIONAL_HEADER=SimpleNamespace(ImageBase=PREFERRED),DIRECTORY_ENTRY_BASERELOC=[])
    reloc=[]
    if name in ('relocation','abs_relocation'):
        i=next(d.MD.disasm(original,SITE));reloc=[SITE+(i.imm_offset if name=='relocation' else i.disp_offset)]
        p.DIRECTORY_ENTRY_BASERELOC=[SimpleNamespace(entries=[SimpleNamespace(type=3,rva=reloc[0])])]
    p.get_data=lambda at,n:original[at-SITE:at-SITE+n] if SITE<=at<SITE+len(original) else b'\xcc'*n
    if name.startswith('native_'):
        first=next(d.MD.disasm(original,SITE));x=dict(rva=SITE,size=first.size,bytes=first.bytes.hex(),op='xadd',source_register='eax',memory={})
        evidence=dead.analyze(p,x);assert evidence['proved'],evidence
        ir=[dict(rva=SITE,size=first.size,bytes=first.bytes.hex(),op='native_add_dead',args=[b.operand(first,o) for o in first.operands],
                 relocations=[],disp_offset=first.disp_offset,imm_offset=0,proof=evidence,locked=True)]
        for i in list(d.MD.disasm(original,SITE))[1:]:
            desc=b.instruction(i,p)
            if evidence['kind']=='guarded_straight_line_memory_kill' and i.address==evidence['kill_rva']:desc['prevalidated_atomic_kill']=True
            ir.append(desc)
    else:ir=[b.instruction(i,p) for i in d.MD.disasm(original,SITE)]
    plan=dict(rva=SITE,window_size=len(original),window_bytes=original.hex(),original_base=PREFERRED,relocations=reloc,ir=ir)
    code=b.compile_block(plan,HELPER)
    rng=random.Random(seed);values={n:rng.getrandbits(32) for n in t.REGS};values.update(esp=STACK,esi=DATA-4,edi=DATA+64,edx=DATA+128,ecx=seed%32)
    if name=='two_loads':values.update(eax=DATA+256,edx=DATA+128)
    if name=='pop_ret':values['esi']=DATA
    if name=='cmp_success':values['eax']=(0x12345678-4*17)&0xffffffff
    if name=='cmp_follow_read':values.update(ecx=DATA,ebp=STACK+0x100)
    flags=2|([0x202,0x6d7,0xcd7,0x842,0x415,0x280,0xc57,0x602][seed%8])
    runtime=bytearray(original)
    for at in reloc:
        off=at-SITE;struct.pack_into('<I',runtime,off,(int.from_bytes(runtime[off:off+4],'little')+base-PREFERRED)&0xffffffff)
    def fresh(patched):
        u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u)
        mapping(base+SITE,4096);u.mem_write(base+SITE,bytes(runtime))
        if patched:
            mapping(base+HELPER,len(code));u.mem_write(base+HELPER,code)
            u.mem_write(base+SITE,d.jump(SITE,HELPER,len(original)))
        mapping(STACK-8192,16384);mapping(DATA&~4095,8192);mapping(TARGET,4096)
        mapping(base+0x1234,4);t.put(u,base+0x1234,0x12345678)
        for off in range(-64,1024,4):t.put(u,DATA+off,(0x12345678+off*17)&0xffffffff)
        t.put(u,STACK,0x12344321 if name=='pop_ret' else TARGET);t.put(u,STACK+4,TARGET)
        if name=='call':
            mapping(base+0x30000,4096);u.mem_write(base+0x30000,d.asm('mov ebx,[esp]; ret',0x30000))
        mapping(base+0x10080,4096)
        for n,r in t.REGS.items():u.reg_write(r,values[n])
        u.reg_write(UC_X86_REG_EFLAGS,flags)
        if patched:
            for va in (DATA,STACK,base+0x1234):
                pd=0xc0300000+(va>>22)*4;pt=0xc0000000+((va>>10)&0x3ffffc);mapping(pd,4);mapping(pt,4)
                t.put(u,pd,0 if guard=='pde_missing' and va==DATA else 0x1000003)
                t.put(u,pt,0 if guard=='pte_missing' and va==DATA else 0x1000001 if guard=='readonly' and va==DATA else 0x1000003)
        return u,mapping
    ref,_=fresh(False);end=base+SITE+len(original);stops={end,base+0x10080,TARGET}
    seen=[]
    def refstop(cpu,at,size,_):
        if at in stops:cpu.emu_stop()
    ref.hook_add(UC_HOOK_CODE,refstop);ref.emu_start(base+SITE,0,count=1000)
    expected_ip=ref.reg_read(UC_X86_REG_EIP);expected={n:ref.reg_read(r) for n,r in t.REGS.items()};expected_flags=ref.reg_read(UC_X86_REG_EFLAGS)
    expected_data=bytes(ref.mem_read(DATA-64,1088));u,_=fresh(True);writes=[]
    cold=bool(guard) or name in ('alias','cmp_alias')
    # Readonly is acceptable for load-only windows.
    if guard=='readonly' and name not in ('store','store_read','alias','cmp_alias') and not name.startswith(('native_','xadd_','cmp_')):cold=False
    def stop(cpu,at,size,_):
        seen.append(at)
        if (cold and at==base+SITE and len(seen)>1) or (not cold and at in stops):cpu.emu_stop()
    u.hook_add(UC_HOOK_CODE,stop)
    def store(cpu,access,at,size,value,_):
        if DATA-64<=at<DATA+1024:writes.append((at,size))
    u.hook_add(UC_HOOK_MEM_WRITE,store)
    try:u.emu_start(base+SITE,0,count=10000)
    except Exception as ex:raise AssertionError((name,seed,guard,hex(u.reg_read(UC_X86_REG_EIP)),str(ex)))
    actual={n:u.reg_read(r) for n,r in t.REGS.items()}
    if cold:
        assert u.reg_read(UC_X86_REG_EIP)==base+SITE,(name,guard,hex(u.reg_read(UC_X86_REG_EIP)))
        assert actual==values,(name,guard,actual,values)
        assert u.reg_read(UC_X86_REG_EFLAGS)==flags,(name,guard,'flags')
        assert not writes and bytes(u.mem_read(base+SITE,len(runtime)))==bytes(runtime),(name,guard,'cold side effect')
    else:
        assert u.reg_read(UC_X86_REG_EIP)==expected_ip,(name,'ip')
        assert actual==expected,(name,seed,'registers',actual,expected)
        assert u.reg_read(UC_X86_REG_EFLAGS)==expected_flags,(name,seed,'flags',hex(u.reg_read(UC_X86_REG_EFLAGS)),hex(expected_flags))
        assert bytes(u.mem_read(DATA-64,1088))==expected_data,(name,seed,'data')
    return dict(name=name,base=hex(base),seed=seed,guard=guard,passed=True)

if __name__=='__main__':
    rows=[]
    for name,text in fixtures:
        for base in (0x80400000,0xf1400000):
            for seed in range(8):rows.append(run(name,text,base,seed))
            if name in ('load','store','store_read','two_loads','pop_ret','memory_cmp','memory_test') or name.startswith(('native_','xadd_','cmp_')):
                for guard in ('pde_missing','pte_missing','readonly'):rows.append(run(name,text,base,1,guard))
        print(name,'PASS',flush=True)
    iteration=int(next((s.split('=')[1] for s in sys.argv if s.startswith('--iteration=')),'29'))
    (d.R/f'reports/iteration{iteration}-block-engine-tests.json').write_text(json.dumps(dict(status='PASS',cases=len(rows),results=rows),indent=2)+'\n')
    print(len(rows),'PASS',flush=True)
