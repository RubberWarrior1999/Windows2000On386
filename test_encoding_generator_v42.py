"""Documented address/opcode alternatives with non-flat DS/SS in CPL3."""
import json,struct,collections
import direct_386_backend as d
import test_direct_386_backend as t
from equivalent_386_encodings import variants,signature,default_segment
from test_user_native_atomics_v33 import ring3,STACK,GDT,TEB,PEB
from unicorn import *
from unicorn.x86_const import *

def trial(raw,seed,readonly=False):
    i=next(d.MD.disasm(raw,0x47000000));u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u);mapping(0x47000000,4096);u.mem_write(0x47000000,raw)
    mapping(STACK-8192,16384);mapping(TEB,4096);mapping(PEB,4096)
    values=dict(eax=(0x7fffffff,0x80000000,0xffffffff,0x12345678)[seed%4],ecx=seed+1,edx=0x1800,ebx=0x1000,esp=STACK,ebp=0x1400,esi=0x2000,edi=0x3000)
    mem=next((o for o in i.operands if o.type==d.X86_OP_MEM),None);target=None
    if mem and i.mnemonic!='lea':
        m=mem.mem
        def reg(r):return values[tname] & (0xffff if i.addr_size==2 else 0xffffffff) if r and (tname:=('e'+i.reg_name(r) if i.reg_name(r) in ('ax','bx','cx','dx','bp','sp','si','di') else i.reg_name(r))) else 0
        ea=(reg(m.base)+reg(m.index)*m.scale+m.disp)&((1<<(8*i.addr_size))-1);segment=i.reg_name(m.segment) if m.segment else default_segment(i.reg_name(m.base) if m.base else '')
        target=(ea+(0x10000000 if segment=='ds' else 0))&0xffffffff;mapping(target,mem.size);u.mem_write(target,(0x89abcdef&((1<<(8*mem.size))-1)).to_bytes(mem.size,'little'))
        if readonly:u.mem_protect(target&~4095,4096,UC_PROT_READ)
    flags=(0x202,0xed7,2,0xcd7)[seed%4];fault=[]
    def bad(cpu,kind,address,n,value,_):fault.append((kind,address,n,cpu.reg_read(UC_X86_REG_EIP)));return False
    u.hook_add(UC_HOOK_MEM_INVALID,bad);start=ring3(u,mapping,0x47000000,values,flags)
    q=0x10000000;u.mem_write(GDT+40,struct.pack('<II',0xffff|(q&0xffff)<<16,((q>>16)&255)|(0xf2<<8)|(0xf<<16)|(0xc<<20)|(q&0xff000000)));u.reg_write(UC_X86_REG_DS,0x2b)
    try:u.emu_start(start,0x47000000+len(raw),count=20)
    except UcError:assert fault
    return dict(regs={n:u.reg_read(r) for n,r in t.REGS.items()},flags=u.reg_read(UC_X86_REG_EFLAGS),fault=fault,data=bytes(u.mem_read(target,mem.size)).hex() if target is not None else None)

def main():
    examples=['lock add [esi],eax','lock add [ebp],eax','lock add [esp],eax','lock add [eax+ebp*2],ecx','lock add word ptr [bp+di],ax',
        'add eax,ecx','sub edx,eax','inc eax','dec ax','and eax,0xffffffff','or byte ptr [ebx],0x80','xor dword ptr [edx],0x10000',
        'not dword ptr [ebp]','neg ecx','xchg eax,edx','xchg dword ptr [ecx],eax','lea ecx,[eax+eax*4]','add dword ptr [bx+si],1','and ax,0xff','lock sub dword ptr [edi+4],1']
    counts=collections.Counter();records=[]
    for asm in examples:
        raw=d.asm(asm,0x47000000);alts=variants(raw,0x47000000)
        for alt in alts:
            new=bytes.fromhex(alt['bytes'])
            for seed in range(4):
                for readonly in (False,True):
                    assert trial(raw,seed,readonly)==trial(new,seed,readonly),(asm,raw.hex(),new.hex(),seed,readonly)
                    counts['EA_segment_GPR_flags_and_fault_cases']+=1
        records.append(dict(asm=asm,bytes=raw.hex(),alternatives=len(alts)))
    out=d.R/'reports/encodings-v42/generator-tests.json';out.parent.mkdir(exist_ok=True);assert not out.exists()
    out.write_text(json.dumps(dict(status='PASS',counts=dict(counts),examples=records,visible_windows=False,scope='Native opcodes in real CPL3, distinct DS and SS bases, 16/32-bit operand/address modes, R/O faults; no execution-cost assumption from size'),indent=2)+'\n');print(dict(counts),'PASS',flush=True)

if __name__=='__main__':main()
