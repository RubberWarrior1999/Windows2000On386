"""Hidden scalar equivalence, overflow and dataflow counterexample tests."""
import json,random,collections,types,struct,time
from pathlib import Path
import direct_386_backend as d
import rewrite_blocks_386 as blocks
import synthesize_arithmetic_v42 as s
from audit_strength_v42 import flag_proof
from audit_arithmetic_exhaustive_v42 import rooted,Constants
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32
from unicorn.x86_const import *
REGS=dict(eax=UC_X86_REG_EAX,ecx=UC_X86_REG_ECX,edx=UC_X86_REG_EDX,ebx=UC_X86_REG_EBX,
 esp=UC_X86_REG_ESP,ebp=UC_X86_REG_EBP,esi=UC_X86_REG_ESI,edi=UC_X86_REG_EDI)

class FakePE:
    def __init__(self,asm,relocations=()):
        self.data=bytearray(d.asm(asm,0x1000).ljust(0x1000,b'\xcc'))
        self.OPTIONAL_HEADER=types.SimpleNamespace(AddressOfEntryPoint=0x1000,SizeOfImage=0x2000,ImageBase=0x400000)
        self.sections=[types.SimpleNamespace(Name=b'.text',VirtualAddress=0x1000,Misc_VirtualSize=4096,SizeOfRawData=4096,Characteristics=0x60000020,get_data=lambda:bytes(self.data))]
        self.DIRECTORY_ENTRY_BASERELOC=[types.SimpleNamespace(entries=[types.SimpleNamespace(rva=x,type=3) for x in relocations])]
    def get_data(self,at,n):return bytes(self.data[at-0x1000:at-0x1000+n])

def facts(asm):
    p=FakePE(asm);fw,edges,pred,roots,targets,reloc,bad,unknown,cut=rooted(p)
    return p,fw,Constants(p,fw,edges,pred,roots,reloc)

def main():
    out=d.R/'reports/strength-v42/exhaustive';out.mkdir(exist_ok=True);counts=collections.Counter();start=time.monotonic()
    for asm,want in [
      ('mov ecx,3; imul eax,ecx; test eax,eax; ret',3),
      ('test edi,edi; jz other; mov ecx,3; jmp join; other: mov ecx,5; join: imul eax,ecx; test eax,eax; ret',None),
      ('test edi,edi; jz other; mov ecx,3; jmp join; other: mov ecx,3; join: imul eax,ecx; test eax,eax; ret',3),
      ('mov ecx,3; call fn; imul eax,ecx; test eax,eax; ret; fn: ret',None)]:
        p,fw,c=facts(asm);at=next(a for a,v in fw.items() if v[1]=='imul');r=c.query(at,'ecx');assert (r[0] if r else None)==want;counts['constant_paths']+=1
    p,fw,c=facts('mov ecx,0x12340000; mov cx,5; imul ax,cx; test eax,eax; ret');at=next(a for a,v in fw.items() if v[1]=='imul')
    assert c.query(at,'cx')[0]==5 and c.query(at,'ecx') is None;counts['partial_register']+=1
    p=FakePE('mov ecx,3; imul eax,ecx; test eax,eax; ret',relocations=(0x1001,));fw,edges,pred,roots,targets,reloc,*_=rooted(p);c=Constants(p,fw,edges,pred,roots,reloc)
    assert c.query(0x1005,'ecx') is None;counts['relocation_not_constant']+=1
    # A non-prologue jump-table case must contribute an unknown incoming state.
    p=FakePE('xor ecx,ecx; jmp join; alternate: mov ecx,[edx]; join: imul eax,ecx; test eax,eax; ret',relocations=(0x1800,))
    alt=next(i.address for i in d.MD.disasm(p.get_data(0x1000,32),0x1000) if i.mnemonic=='mov');struct.pack_into('<I',p.data,0x800,0x400000+alt)
    fw,edges,pred,roots,targets,reloc,*_=rooted(p);c=Constants(p,fw,edges,pred,roots,reloc);at=next(a for a,v in fw.items() if v[1]=='imul')
    assert c.query(at,'ecx') is None;counts['indirect_join_counterexample']+=1
    for suffix,want in [('test eax,eax; ret',True),('jo bad; ret; bad: ret',False),('shl edx,cl; mov [edi],edx; ret',False),
      ('shl edx,2; mov [edi],edx; ret',False),('shl edx,2; test eax,eax; ret',True),('bswap edx; test eax,eax; ret',False),
      ('div edx; test eax,eax; ret',False),('pushfd; test eax,eax; ret',False),('mov edx,[edi]; test eax,eax; ret',False)]:
        p,fw,c=facts('imul eax,ecx,3; '+suffix);i=next(d.MD.disasm(p.get_data(0x1000,15),0x1000));proof=flag_proof(p,fw,0x1000+i.size,{'CF','OF'},0x1000)
        assert proof['proved']==want,(suffix,proof);counts['flags_and_fault_barriers']+=1
    p,fw,c=facts('test eax,eax; ret');assert not flag_proof(p,fw,0x1000,{'CF','OF'},0)['proved'];counts['instruction_fetch_page']+=1
    factors=set(s.REQUESTED)|{-128,-127,-65,-33,-17,-9,-8,-5,-3,-2,255,257,100,1000,0x7fffffff,-0x80000000}
    # Include every immediate multiplier recovered in the exact priority images.
    previous=json.loads((d.R/'reports/strength-v42/audit-expanded.json').read_text())
    for row in previous['modules']:
        factors.update(s.signed(x['multiplier'],32) for x in row['imul_inventory'] if x['recovered_code'] and x['multiplier'] is not None)
    shapes=[(32,'eax','eax'),(32,'eax','ecx'),(32,'edi','ebp'),(16,'ax','ax'),(16,'dx','bp')]
    edge=(0,1,2,0xffffffff,0x7fffffff,0x80000000,0x7fff,0x8000,0xffff,0x12345678)
    recipes=0
    for width,dst,src in shapes:
        for factor0 in sorted(factors):
            factor=s.signed(factor0,width)
            for recipe in s.synthesize(factor,dst,src,width,max_bytes=6 if width==32 else 5):
                code=bytes.fromhex(recipe['bytes']);u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0x10000,4096);u.mem_write(0x10000,code);recipes+=1
                need=s.differing_defined_flags(factor,recipe,dst,src);rng=random.Random(factor0&0xffffffff)
                for ix,value in enumerate(edge+(rng.getrandbits(32),rng.getrandbits(32))):
                    values={r:rng.getrandbits(32) for r in REGS};sf=blocks.FAMILIES[src][0];df=blocks.FAMILIES[dst][0];values[sf]=value
                    for name,reg in REGS.items():u.reg_write(reg,values[name])
                    flags=(0x202,0xed7,2,0x447)[ix%4];u.reg_write(UC_X86_REG_EFLAGS,flags);u.emu_start(0x10000,0x10000+len(code),count=12)
                    result=(value*factor)&((1<<width)-1);expected=dict(values);expected[df]=(values[df]&~((1<<width)-1))|result
                    actual={name:u.reg_read(reg) for name,reg in REGS.items()};assert actual==expected,(factor,dst,src,recipe,values,actual,expected)
                    signed_product=s.signed(value,width)*factor;overflow=not(-(1<<(width-1))<=signed_product<(1<<(width-1)))
                    final=u.reg_read(UC_X86_REG_EFLAGS)
                    for name,mask in [('CF',1),('OF',0x800)]:
                        if name not in need:assert bool(final&mask)==overflow,(factor,recipe,name,value)
                    assert (final^flags)&~0x8d5==0,(recipe,hex(flags),hex(final))
                    counts['recipe_GPR_width_and_overflow_cases']+=1
                u=None
    report=dict(status='PASS',cases=dict(counts),total=sum(counts.values()),recipes=recipes,actual_constants_or_requested_values=len(factors),
        operand_widths=[16,32],register_alias_and_EBP_encodings_tested=True,extra_scratch_registers_used=False,visible_windows=False,
        scope='Functional Unicorn tests and CFG counterexamples; timing comes only from the separate real 86Box/PIT microbenchmarks',seconds=time.monotonic()-start)
    target=out/'research-tests.json';assert not target.exists();target.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2),flush=True)

if __name__=='__main__':main()
