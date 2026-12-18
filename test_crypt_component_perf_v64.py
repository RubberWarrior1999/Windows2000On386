"""Real-byte CPL3 normal-path comparison; Unicorn is not an Am386/#UD/MMU certificate."""
import importlib,json,random,struct
from perf_storage_v59 import R,sha
from portable_arithmetic_proofs_v56 import dependency

OUT=R/'reports/performance-v64/crypt-contracts'
U=dependency('unicorn');C=importlib.import_module('unicorn.x86_const');P=dependency('pefile');K=dependency('keystone')
REGS={n:getattr(C,'UC_X86_REG_'+n.upper()) for n in ['eax','ecx','edx','ebx','esp','ebp','esi','edi']}
BASE=0x7c740000;KB=0x7c570000;SP=0x60008000;END=0x61000000;OBJ=0x50000000;DATA=0x50002000

class Machine:
    def __init__(self,alternative):
        self.u=u=U.Uc(U.UC_ARCH_X86,U.UC_MODE_32);self.source=R/'reports/performance-v64/callers/crypt32.dll';self.api=R/'reports/performance-v64/callers/kernel32.dll'
        for path,base in [(self.source,BASE),(self.api,KB)]:
            raw=P.PE(str(path)).get_memory_mapped_image();u.mem_map(base,(len(raw)+4095)&~4095);u.mem_write(base,raw)
        assert u.mem_read(BASE+0xd56a,6).hex()=='8d460c50ffd7'
        if alternative:u.mem_write(BASE+0xd56a,bytes.fromhex('8d4e0cf0ff01'))
        u.mem_write(BASE+0x1210,struct.pack('<I',KB+0xb5c0))
        for at,size in [(SP-0x2000,0x4000),(OBJ,0x4000),(END,4096),(0x92000000,4096),(0x93006000,0x4000),(0x94000000,4096)]:u.mem_map(at,size)
        gdt=0x92000000
        for at,value in {8:0x00cf9a000000ffff,16:0x00cf92000000ffff,24:0x00cffa000000ffff,32:0x00cff2000000ffff}.items():u.mem_write(gdt+at,struct.pack('<Q',value))
        u.reg_write(C.UC_X86_REG_GDTR,(0,gdt,4095,0))
        for reg,val in [(C.UC_X86_REG_CS,8),(C.UC_X86_REG_SS,16),(C.UC_X86_REG_DS,0x23),(C.UC_X86_REG_ES,0x23)]:u.reg_write(reg,val)
        u.reg_write(C.UC_X86_REG_ESP,0x93008000)
        boot=bytes(K.Ks(K.KS_ARCH_X86,K.KS_MODE_32).asm(f'push 0x23; push {SP}; push 0x202; push 0x1b; push {END}; iretd',addr=0x94000000)[0]);u.mem_write(0x94000000,boot);u.emu_start(0x94000000,END,count=20)
        assert u.reg_read(C.UC_X86_REG_CS)==0x1b
        self.events=[];self.faults=[]
        def event(cpu,access,at,size,value,unused):
            if OBJ<=at<OBJ+0x4000:self.events.append(dict(kind='write' if access==U.UC_MEM_WRITE else 'read',address=at,width=size,value=value if access==U.UC_MEM_WRITE else None))
        u.hook_add(U.UC_HOOK_MEM_READ|U.UC_HOOK_MEM_WRITE,event)
        def invalid(cpu,access,at,size,value,unused):
            self.faults.append(dict(access=access,address=at,width=size,EIP=cpu.reg_read(C.UC_X86_REG_EIP),EAX=cpu.reg_read(C.UC_X86_REG_EAX),CF=cpu.reg_read(C.UC_X86_REG_EFLAGS)&1));return False
        u.hook_add(U.UC_HOOK_MEM_INVALID,invalid)
    def run(self,count,second,branch,seed,fault=False,resume=False):
        u=self.u;rng=random.Random(seed);values={n:rng.getrandbits(32) for n in REGS};values['esp']=SP
        for n,r in REGS.items():u.reg_write(r,values[n])
        u.reg_write(C.UC_X86_REG_EFLAGS,[0x202,0x2d7,0xe02,0xed7][seed%4])
        obj=OBJ+0xfec if fault else OBJ+0x100
        def put(a,v):u.mem_write(a,struct.pack('<I',v&0xffffffff))
        put(SP,END);put(SP+4,obj);put(obj+12,count);put(obj+20,DATA);put(DATA+0x40,second);u.mem_write(DATA+12,bytes([4 if branch else 0]))
        self.events=[];self.faults=[]
        if fault:u.mem_protect(OBJ+0x1000,4096,U.UC_PROT_NONE)
        try:u.emu_start(BASE+0xd55c,END,count=200)
        except U.UcError:
            assert fault and self.faults
        finally:
            if fault:u.mem_protect(OBJ+0x1000,4096,U.UC_PROT_ALL)
        if fault and resume:
            # Outside the memory hook. This is a transparent retry in this engine,
            # not a Windows COW/SEH or native 386 page-fault-handler experiment.
            u.emu_start(u.reg_read(C.UC_X86_REG_EIP),END,count=200)
            assert u.reg_read(C.UC_X86_REG_EIP)==END
        if not fault:assert u.reg_read(C.UC_X86_REG_EIP)==END and u.reg_read(C.UC_X86_REG_CS)==0x1b
        return dict(regs={n:u.reg_read(r) for n,r in REGS.items()},defined_flags=u.reg_read(C.UC_X86_REG_EFLAGS)&~0x10,counter=struct.unpack('<I',u.mem_read(obj+12,4))[0],second_counter=struct.unpack('<I',u.mem_read(DATA+0x40,4))[0],data_events=self.events,faults=self.faults)

def main():
    a,b=Machine(False),Machine(True);rng=random.Random(0x6432);values=[0,1,2,0x7ffffffe,0x7fffffff,0x80000000,0xfffffffe,0xffffffff]+[rng.getrandbits(32) for _ in range(1016)];cases=0
    for branch in [False,True]:
        for seed,value in enumerate(values):
            x=a.run(value,value^0x55555555,branch,seed);y=b.run(value,value^0x55555555,branch,seed);assert x==y,(branch,seed,x,y);cases+=1
    faults=[];resumes=[]
    for count in [0,0xffffffff]:
        x=a.run(count,0,False,0,True);y=b.run(count,0,False,0,True)
        assert x['counter']==y['counter']==((count+1)&0xffffffff)
        for key in ['address','width','EIP']:assert x['faults'][0][key]==y['faults'][0][key]
        faults.append(dict(initial_count=count,original=x['faults'][0],alternative=y['faults'][0],atomic_update_committed_once_in_both=True,temporary_EAX_can_differ=x['faults'][0]['EAX']!=y['faults'][0]['EAX']))
        x=a.run(count,0,False,0,True,True);y=b.run(count,0,False,0,True,True)
        for key in ['regs','defined_flags','counter','second_counter','data_events']:assert x[key]==y[key],(key,x,y)
        assert x['counter']==((count+1)&0xffffffff)
        resumes.append(dict(initial_count=count,all_return_registers_and_defined_flags_match=True,counter_updated_once=True,common_faulting_MOV_retried=True))
    record=dict(source_SHA256=sha(a.source),API_source_SHA256=sha(a.api),test_source_SHA256=sha(__file__),normal_cases=cases,both_function_branches=True,CPL=3,full_GPRs_defined_flags_and_nonstack_data_events_match=True,frozen_read_faults=faults,
        engine='Unicorn x86-32; reference XADD executes natively in this engine. No Am386 #UD handler, timing, concurrency or Windows MMU claim.',
        transparent_retry_tests=resumes,faults_repaired_or_resumed=True,fault_context_consumers_closed=False,architectural_undefined_AF_compared=False,integration_approved=False,production_promoted=False)
    (OUT/'component-tests-r2.json').write_text(json.dumps(record,indent=2));print('CRYPT_COMPONENT_PASS',cases,'CPL3 comparisons; 2 frozen faults and 2 transparent retries; Windows contracts open',flush=True)

if __name__=='__main__':main()
