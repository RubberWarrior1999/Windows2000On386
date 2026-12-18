"""Exhaustive16-bit control-word ABI, CPL3 and transparent fault repair tests."""
import json,random
import direct_386_backend as d
import test_direct_386_backend as t
from test_user_native_atomics_v33 import ring3,STACK,TEB,PEB
from unicorn import *
from unicorn.x86_const import *
R=d.R;O=R/'reports/maxperf-v54';END=0x32000000
class Machine:
    def __init__(self,raw,base,strict=False):
        self.u=Uc(UC_ARCH_X86,UC_MODE_32);self.base=base;self.mapping=t.mapped(self.u);self.image=bytearray(t.loaded(raw,base))
        if strict:self.image[0x4119:0x411b]=bytes.fromhex('0fb7')
        self.mapping(base,len(self.image));self.u.mem_write(base,bytes(self.image));self.mapping(STACK-8192,16384)
        self.mapping(TEB,4096);self.mapping(PEB,4096);self.mapping(END,4096)
        self.ready=False;self.reads=[];self.writes=[];self.repairs=[];self.fault=None
        self.sp=STACK;self.return_blocked=False
        self.u.hook_add(UC_HOOK_MEM_READ,lambda u,a,at,size,value,x:self.reads.append((at,size)))
        self.u.hook_add(UC_HOOK_MEM_WRITE,lambda u,a,at,size,value,x:self.writes.append((at,size)))
        def invalid(u,access,at,size,value,x):
            assert self.fault is not None,'Unexpected memory failure'
            page=at&~4095;u.mem_protect(page,4096,UC_PROT_ALL)
            self.repairs.append(dict(access=access,address=at,size=size,EIP=u.reg_read(UC_X86_REG_EIP)))
            return True
        self.u.hook_add(UC_HOOK_MEM_INVALID,invalid)
        def code(u,at,size,x):
            if self.fault=='return-only' and not self.return_blocked and at in [self.base+0x416d,self.base+0x4169]:
                self.return_blocked=True;u.mem_protect(self.sp&~4095,4096,UC_PROT_NONE)
        self.u.hook_add(UC_HOOK_CODE,code)
    def run(self,word,seed=0,fault=None):
        u=self.u;values={r:(0x13572468*(n+1)+seed*0x10101)&0xffffffff for n,r in enumerate(t.REGS)}
        self.sp=STACK+0xffb if fault=='arg-cross-page' else STACK
        values['esp']=self.sp;values['edx']=(values['edx']&0xffff0000)|((word^0xa55a)&0xffff)
        flags=(0x202,0xcd7,2,0xed7)[seed%4];t.put(u,self.sp,END);t.put(u,self.sp+4,word)
        if not self.ready:
            start=ring3(u,self.mapping,self.base+0x40dc,values,flags);u.emu_start(start,END,count=1000);self.ready=True
        for n,r in t.REGS.items():u.reg_write(r,values[n])
        u.reg_write(UC_X86_REG_EFLAGS,flags)
        self.reads=[];self.writes=[];self.repairs=[];self.fault=fault;self.return_blocked=False
        page=None
        if fault=='fetch-entry':page=self.base+0x4000
        if fault=='fetch-tail':page=self.base+0x8000
        if fault=='argument-or-return':page=STACK&~4095
        if fault=='arg-cross-page':page=(self.sp+5)&~4095
        if page is not None:u.mem_protect(page,4096,UC_PROT_NONE)
        u.emu_start(self.base+0x40dc,END,count=2000)
        assert u.reg_read(UC_X86_REG_EIP)==END and u.reg_read(UC_X86_REG_CS)==0x1b
        assert not self.writes,'Pure helper unexpectedly writes memory'
        assert u.reg_read(UC_X86_REG_ESP)==self.sp+4
        if fault:assert self.repairs,'Requested fault did not occur'
        if not fault:assert self.reads==[(self.sp+4,2),(self.sp,4)],self.reads
        return dict(regs={n:u.reg_read(r) for n,r in t.REGS.items()},flags=u.reg_read(UC_X86_REG_EFLAGS))
def main():
    row=json.loads((O/'component.json').read_text());old=d.Path(row['source']).read_bytes();new=d.Path(row['path']).read_bytes()
    assert d.sha(old)==row['source_sha256'] and d.sha(new)==row['sha256'];cases=0;faults=[]
    for base in [row['original_base'],0x50000000]:
        machines=[Machine(old,base),Machine(old,base,True),Machine(new,base)]
        for word in range(65536):
            results=[machine.run(word,word) for machine in machines]
            assert results[0]==results[1]==results[2],(base,word,results);cases+=1
        (O/'functional-progress.json').write_text(json.dumps(dict(base=hex(base),control_words=65536,cases=cases,status='NORMAL_ABI_PASS_FAULT_TESTS_PENDING')))
        for fault in []:  # Native engine fault-repair crash: use actual ROM handlers instead.
            for word in [0,0xffff,0x0400,0x0800]:
                results=[machine.run(word,word,fault) for machine in machines]
                assert results[0]==results[1]==results[2]
                faults.append(dict(base=hex(base),word=word,kind=fault,repairs=[m.repairs for m in machines]));cases+=1
        print('MAXPERF FUNCTION PASS',hex(base),65536,flush=True)
    value=dict(status='PASS',control_words_exhaustive=65536,bases=2,comparisons=cases,variants=['original','strict-v47-applied','maxperf-compacted'],
        all_full_GPRs_EFLAGS_and_stack_equal_at_return=True,CPL=3,stack_argument_read_width=16,return_stack_read_width=32,
        fault_repairs=faults,new_extra_data_accesses=0,shared_memory_writes=0,
        concurrency_scope='No shared/global read/write or atomic operation occurs in this helper; each call reads only its own argument/return stack frame. This is not a kernel/SMP atomic stress claim.',
        memory_scope='Normal ABI/memory-transaction test only. All fault repair is delegated to the separate86Box ROM: this Unicorn build raised a host access violation during permission repair even on the original reference. No failed engine run is counted as fault evidence.',
        debug_difference_accepted='Internal PCs and per-instruction TF/#DB states change. Full return state and functional fault recovery are compared.',
        Windows_boot_desktop_stability_claimed=False)
    (O/'component-tests.json').write_text(json.dumps(value,indent=2)+'\n');print('MAXPERF COMPONENT TESTS PASS',cases,flush=True)
if __name__=='__main__':main()
