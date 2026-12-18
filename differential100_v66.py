"""Exact public API normal/fault/stack differential; no Windows emulation claim."""
import datetime,random,struct
from v66_common import *
import arithmetic100_v66 as A

def main():
    storage(extra=16<<20);uc=dependency('unicorn');from unicorn import x86_const as X
    pe=A.D.pefile.PE(str(A.SOURCE));base=pe.OPTIONAL_HEADER.ImageBase;entry=next(e.address for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name==b'RtlTimeToTimeFields');raw=pe.get_memory_mapped_image();fast=bytearray(raw);fast[A.RVA:A.RVA+24]=A.NEW
    regs=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];ids=[getattr(X,'UC_X86_REG_'+r.upper()) for r in regs];rng=random.Random(0x66100);epoch=datetime.datetime(1601,1,1);values=[0,1,9,10,9999,10000,864000000000-1,864000000000,2**32-1,2**32,2**63-1,2**63,2**64-1]
    for year in (1601,1604,1700,1800,1900,2000,2100,2400,9999):
        for month,day in ((1,1),(2,28),(3,1),(12,31)):
            d=datetime.datetime(year,month,day)-epoch;ticks=d.days*864000000000
            values.extend(v for v in (ticks-1,ticks,ticks+1) if 0<=v<2**64)
    values+= [rng.getrandbits(64) for _ in range(128)];rows=[];writes=[];oracle_pass=0
    def invoke(image,ticks,kind,initial):
        em=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_32);em.mem_map(base,(len(image)+4095)//4096*4096);em.mem_write(base,bytes(image));em.mem_map(0x41000000,0x4000);stack=0x41002000;em.mem_write(0x41000000,b'\xa5'*0x4000);em.mem_map(0x49000000,4096);input_at=0x51000010;output=0x51001020;em.mem_map(0x51000000,0x3000);em.mem_write(input_at,struct.pack('<Q',ticks));em.mem_write(0x51001000,b'\x5a'*0x2000)
        if kind=='output-unmapped':output=0x52000000
        elif kind=='output-read-only':em.mem_protect(0x51001000,4096,uc.UC_PROT_READ)
        elif kind=='output-straddles-unmapped':output=0x51001ff8;em.mem_unmap(0x51002000,4096)
        elif kind=='input-unmapped':input_at=0x53000000
        em.mem_write(stack,struct.pack('<III',0x49000000,input_at,output));initial=list(initial);initial[4]=stack
        for reg,value in zip(ids,initial):em.reg_write(reg,value)
        em.reg_write(X.UC_X86_REG_EFLAGS,0x202);events=[]
        def write_hook(u,access,address,size,value,user):events.append((u.reg_read(X.UC_X86_REG_EIP)-base,address,size,value&((1<<(size*8))-1)))
        em.hook_add(uc.UC_HOOK_MEM_WRITE,write_hook)
        error=None
        try:em.emu_start(base+entry,0x49000000,count=20000)
        except uc.UcError as e:error=e.errno
        return dict(GPR=[em.reg_read(reg) for reg in ids],EFLAGS=em.reg_read(X.UC_X86_REG_EFLAGS),EIP=em.reg_read(X.UC_X86_REG_EIP),error=error,output=bytes(em.mem_read(0x51001000,4096)),stack=bytes(em.mem_read(0x41000000,0x4000)),writes=events)
    for n,ticks in enumerate(values):
        initial=[rng.getrandbits(32) for _ in regs];a=invoke(raw,ticks,'normal',initial);b=invoke(fast,ticks,'normal',initial);assert a==b,(n,ticks,'normal');assert a['error'] is None and a['GPR'][4]==0x4100200c
        fields=struct.unpack_from('<8h',a['output'],0x20);oracle=False
        try:
            d=epoch+datetime.timedelta(microseconds=ticks//10);expected=(d.year,d.month,d.day,d.hour,d.minute,d.second,d.microsecond//1000,(d.weekday()+1)%7);assert fields==expected,(ticks,fields,expected);oracle=True;oracle_pass+=1
        except OverflowError:pass
        rows.append(dict(ticks=hex(ticks),normal_equal=True,Gregorian_oracle_checked=oracle,fields=list(fields)))
    fault_rows=[]
    for kind in ('output-unmapped','output-read-only','output-straddles-unmapped','input-unmapped'):
        for ticks in (0,132223104000000000,2**64-1):
            initial=[rng.getrandbits(32) for _ in regs];a=invoke(raw,ticks,kind,initial);b=invoke(fast,ticks,kind,initial);assert a==b,(kind,ticks);assert a['error'] is not None
            fault_rows.append(dict(kind=kind,ticks=hex(ticks),fault_RVA=a['EIP']-base,error=a['error'],complete_context_equal=True,ordered_writes_equal=True,stack_equal=True))
    save('arithmetic/100-public-API-differential.json',dict(source_sha256=A.SOURCE_SHA,public_API_RVA=entry,preferred_base=base,normal_cases=len(rows),Gregorian_oracle_cases=oracle_pass,normal=rows,fault_cases=fault_rows,seed=0x66100,all_complete_GPR_EFLAGS_stack_and_ordered_writes_equal=True,engine='Unicorn '+uc.__version__,scope='Concrete complete source API and fault encoding regression. Does not certify Windows MM, COW, actual image load or physical 386/486.',Windows_qualified=False))
    print('Full source API',len(rows),'normal,',len(fault_rows),'faults,',oracle_pass,'Gregorian oracle cases passed',flush=True)

if __name__=='__main__':main()
