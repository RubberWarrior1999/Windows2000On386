"""Check the compiled guest's handwritten call/capture ABI before Windows runs."""
import struct
from pathlib import Path
from active_helpers_v58 import sha
from contracts_v61 import put
from dxt_shared_v61 import candidate
from dxt_windows_frequency_v61 import LAB
import direct_386_backend as d
import test_direct_386_backend as t
from test_user_native_atomics_v33 import ring3,STACK
from unicorn import *
from unicorn.x86_const import *

def symbol(pe,raw,name):
    at=pe.FILE_HEADER.PointerToSymbolTable;n=pe.FILE_HEADER.NumberOfSymbols;strings=at+18*n;index=0
    while index<n:
        record=raw[at+18*index:at+18*(index+1)];key=record[:8]
        if key[:4]==bytes(4):start=strings+int.from_bytes(key[4:8],'little');key=raw[start:raw.index(b'\0',start)]
        else:key=key.rstrip(b'\0')
        if key.decode(errors='replace')==name:return pe.sections[struct.unpack_from('<h',record,12)[0]-1].VirtualAddress+int.from_bytes(record[8:12],'little')
        index+=1+record[17]
    raise ValueError('Missing exact ABI symbol '+name)

def main():
    raw=(LAB/'B43PROBE.EXE').read_bytes();pe=d.pefile.PE(data=raw);base=pe.OPTIONAL_HEADER.ImageBase;invoke=base+symbol(pe,raw,'_mm_invoke@12');inv,h,im,iat,identity,old,new=candidate();rows=[]
    for seed in [0,0x7fffffff,0xffffffff,0x10203040]:
        values=[]
        for body in [old,new]:
            u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u);helper_base=0x50000000;target=0x45000140;output=0x45002000;stop=0x49000000
            for at,size in [(base,pe.OPTIONAL_HEADER.SizeOfImage),(helper_base,0x60000),(target,4),(output,4096),(stop,4096),(STACK-8192,16384),(identity['pointer'],32)]:mapping(at,size)
            u.mem_write(base,pe.get_memory_mapped_image());u.mem_write(helper_base+h['start'],body);u.mem_write(identity['pointer'],bytes.fromhex(identity['implementation_bytes']));t.put(u,helper_base+iat,identity['pointer']);t.put(u,target,seed)
            for n,v in enumerate([stop,helper_base+h['start'],target,output]):t.put(u,STACK+4*n,v)
            initial={r:0x11111111*(n+1)&0xffffffff for n,r in enumerate(t.REGS)};initial['esp']=STACK
            entry=ring3(u,mapping,invoke,initial,0x202);u.emu_start(entry,stop,count=1000)
            final={r:u.reg_read(reg) for r,reg in t.REGS.items()};expected=dict(initial,esp=STACK+16);assert final==expected and u.reg_read(UC_X86_REG_EFLAGS)==0x202 and u.reg_read(UC_X86_REG_CS)&3==3
            captured=list(struct.unpack('<9I',u.mem_read(output,36)));assert captured[7]==1 and captured[6]==target
            values.append(dict(capture=captured,caller_restored=True,target=t.get(u,target)))
        assert values[0]==values[1] and values[0]['target']==(seed+1)&0xffffffff
        rows.append(dict(seed=seed,passed=True,original=values[0],candidate=values[1]))
    put('DXTMSFT/windows-frequency/compiled-ABI-tests.json',dict(executable_sha256=sha(raw),invoke_RVA=invoke-base,cases=rows,passed=True,scope='Compiled wrapper ABI and normal CPL3 helper endpoints in Unicorn; not Windows SEH/COW validation'))
    print('Compiled Windows test ABI PASS',len(rows)*2,'CPL3 calls',flush=True)

if __name__=='__main__':main()
