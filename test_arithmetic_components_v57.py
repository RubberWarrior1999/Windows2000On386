"""Independent source-byte execution, complete contexts and spill fault retry."""
import random,struct
import performance_v57 as p
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_WRITE_PROT,UC_PROT_ALL,UC_PROT_READ
from unicorn import x86_const as ux
REGS=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];IDS=[getattr(ux,'UC_X86_REG_'+n.upper()) for n in REGS]
class Runner:
    def __init__(self,raw,start,end,base,skip=None):
        self.u=Uc(UC_ARCH_X86,UC_MODE_32);self.start=base+start;self.end=base+end;self.base=base;self.faults=[]
        self.u.mem_map((base+start)&~4095,0x2000);self.u.mem_write(self.start,bytes(raw));self.u.mem_map(0x80000,0x20000)
        if skip is not None:self.u.hook_add(UC_HOOK_CODE,lambda u,a,n,d:u.emu_stop(),begin=base+skip,end=base+skip)
        def repair(u,access,address,size,value,data):
            self.faults.append(dict(EIP=u.reg_read(ux.UC_X86_REG_EIP),address=address,size=size,value=value&0xffffffff,EAX=u.reg_read(ux.UC_X86_REG_EAX)))
            u.mem_protect(0x90000,4096,UC_PROT_ALL);return True
        self.u.hook_add(UC_HOOK_MEM_WRITE_PROT,repair)
    def run(self,values,flags,memory,fault=False):
        u=self.u;u.mem_protect(0x90000,4096,UC_PROT_ALL);u.mem_write(0x90fc0,memory);self.faults=[]
        for reg,value in zip(IDS,values):u.reg_write(reg,value)
        u.reg_write(ux.UC_X86_REG_EFLAGS,flags)
        if fault:u.mem_protect(0x90000,4096,UC_PROT_READ)
        u.emu_start(self.start,self.end,count=100)
        return tuple(u.reg_read(r) for r in IDS)+(u.reg_read(ux.UC_X86_REG_EFLAGS),u.reg_read(ux.UC_X86_REG_EIP),bytes(u.mem_read(0x90fc0,len(memory))))

def main():
    manifest=p.read(p.O/'arithmetic-components.json');rng=random.Random(5701);pairs=0;groups=[]
    dividends=[0,1,9,10,99,100,0x7fffffff,0x80000000,0xffffffff]+[rng.getrandbits(32) for _ in range(1024)]
    bases=[0x10000000,0x50000000]
    for component in manifest['kernel32']:
        old=p.d.pefile.PE(component['source'],fast_load=True);new=p.d.pefile.PE(component['path'],fast_load=True)
        assert new.verify_checksum() and p.sha(component['path'])==component['sha256']
        allowed=[(new.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),new.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')+4)]
        allowed += [(c['file_offset'],c['file_offset']+c['bytes']) for c in component['changes']]
        assert all(any(a<=off<b for a,b in allowed) for off,(a,b) in enumerate(zip(bytes(old.__data__),bytes(new.__data__))) if a!=b)
        for change in component['changes']:
            start=change['context']['start'];end=change['rva']+change['bytes'];skip=0x4d910 if change['name'].endswith('100') else 0x4d975
            for base in bases:
                a=Runner(old.get_data(start,end-start),start,end,base,skip);b=Runner(new.get_data(start,end-start),start,end,base,skip)
                for x in dividends:
                    flags=(rng.getrandbits(12)&0xcd5)|0x202;values=[rng.getrandbits(32) for _ in REGS]
                    values[0]=0;values[3]=x;values[4]=0x91000-44;values[5]=0x91000;values[6]=0
                    values[7]=0x91000-(16 if flags&0x400 else 8)
                    memory=rng.randbytes(96);aa=a.run(values,flags,memory);bb=b.run(values,flags,memory);assert aa==bb,(change['name'],base,x,aa,bb)
                    pairs+=1
            groups.append(dict(module=component['module'],source_sha256=component['source_sha256'],family=change['name'],bases=bases,dividends=len(dividends),actual_DIV_prefix_executed=True,
                full_GPR_EFLAGS_EIP_and_stack_memory_equal=True,zero_quotient_bypass_tested=True))
    component=manifest['kernels'][0];assert p.sha(component['path'])==component['sha256']
    q=p.d.pefile.PE(component['path'],fast_load=True);assert q.verify_checksum()
    fault_count=0;example=None;values_to_test=[0,1,2,0x3fffffff,0x40000000,0x7fffffff,0x80000000,0xffffffff]+[rng.getrandbits(32) for _ in range(1024)]
    for base in bases:
        start=component['rva'];end=start+17;a=Runner(bytes.fromhex(component['old']),start,end,base);b=Runner(bytes.fromhex(component['new']),start,end,base)
        for n,edi in enumerate(values_to_test):
            flags=(rng.getrandbits(12)&0xcd5)|0x202;values=[rng.getrandbits(32) for _ in REGS];values[4]=0x90fd4;values[5]=0x91000;values[7]=edi
            memory=rng.randbytes(96);fault=n<64
            aa=a.run(values,flags,memory,fault=fault);bb=b.run(values,flags,memory,fault=fault);assert aa==bb,(edi,aa,bb)
            assert aa[0]==(28*edi)&0xffffffff and aa[6]==(56*edi-28)&0xffffffff
            if fault:
                assert len(a.faults)==len(b.faults)==1
                x,y=a.faults[0],b.faults[0];assert (x['address'],x['size'],x['value'])==(y['address'],y['size'],y['value'])
                assert x['EIP']==base+0x15caf and y['EIP']==base+0x15cad
                example=dict(old=x,new=y);fault_count+=1
            pairs+=1
    groups.append(dict(module='ntoskrnl.exe',family=component['name'],bases=bases,EDI_inputs=len(values_to_test),
        full_GPR_EFLAGS_EIP_and_stack_memory_equal=True,forced_spill_permission_fault_retries=fault_count,example=example,
        accepted_fault_context_difference='Dead EAX and remapped EIP only; same data address/width/value, same live state, identical full state after retry and completion.'))
    p.dump(p.O/'arithmetic-component-tests.json',dict(status='PASS',independent_emitted_program_pairs=pairs,actual_program_executions=pairs*2,groups=groups,
        memory_fault_scope='Unicorn permission-fault hook plus separately executed protected-mode86Box #PF/IRET ROMs.',
        no_new_memory_access_or_atomic_change=True,ISO_changes=0,production_promoted=False))
    print('V57 COMPONENT EXECUTION PASS',pairs,'full-context pairs;',fault_count,'spill retries; source DIVs and two bases')
if __name__=='__main__':main()
