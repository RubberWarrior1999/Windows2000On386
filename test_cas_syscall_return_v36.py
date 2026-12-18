"""Execute W2K's real INT-2E entry/copy/dispatch/IRETD path in an offline fixture.

The hardware interrupt's five pushed words and initialized boot tables are
fixtures. The original dispatcher, copied arguments, patched QSI gate/helper,
return sequence and NTDLL RET 16 are actual final PE bytes. No MM call is
needed by these resident-RAM cases; this is not a real NT boot or cycle test.
"""
import json, struct
from pathlib import Path
import direct_386_backend as d
import test_direct_386_backend as t
from test_cas_syscall_lab_v36 import M,O,machine,THREAD
from test_user_native_atomics_v33 import GDT,TEB
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.x86_const import *

S=0x73008000;KTOP=0x93008000;PCR=0xffdff000;DONE=0x61000000;TABLE=0x76000000
ENTRY={'ntoskrnl.exe':0x64f70,'ntkrnlmp.exe':0x682e0}


def run(k,base,old,expected,desired,flags,bad=False):
    u,mapping=machine(k,base)
    for at,n in ((GDT,4096),(TEB,4096),(S-4096,8192),(KTOP-0x10000,0x11000),(PCR,4096),(TABLE,8192),(DONE,4096)):
        mapping(at,n)
    for at,value in {8:0x00cf9a000000ffff,16:0x00cf92000000ffff,24:0x00cffa000000ffff,32:0x00cff2000000ffff}.items():
        u.mem_write(GDT+at,struct.pack('<Q',value))
    for slot,b,access in ((48,PCR,0x92),(56,TEB,0xf2)):
        low=0xffff|((b&0xffff)<<16);high=((b>>16)&0xff)|(access<<8)|(0xf<<16)|(0xc<<20)|(b&0xff000000)
        u.mem_write(GDT+slot,struct.pack('<II',low,high))
    u.reg_write(UC_X86_REG_GDTR,(0,GDT,4095,0))
    for reg,value in ((UC_X86_REG_CS,8),(UC_X86_REG_SS,16),(UC_X86_REG_DS,0x23),(UC_X86_REG_ES,0x23),(UC_X86_REG_FS,0x3b)):
        u.reg_write(reg,value)
    # Model only boot-time table initialization, using W2K's descriptor layout.
    descriptor=base+k['exports']['KeServiceDescriptorTable']
    for off,val in ((0,TABLE),(8,256),(12,TABLE+4096)):t.put(u,descriptor+off,val)
    t.put(u,TABLE+0x97*4,base+k['qsi_entry_rva']);u.mem_write(TABLE+4096+0x97,b'\x10')
    t.put(u,PCR,0xffffffff);t.put(u,PCR+0x124,THREAD);u.mem_write(PCR+0x138,b'\x03')
    t.put(u,THREAD+0xdc,descriptor);u.mem_write(THREAD+0x134,b'\x01')
    u.mem_write(base+k['exports']['KeNumberProcessors'],b'\x01')
    t.put(u,base+k['exports']['MmUserProbeAddress'],0x7fff0000)
    feature=0x73cfc if k['name']=='ntoskrnl.exe' else 0x782dc
    t.put(u,base+feature,0)  # A 386 has no SYSENTER/SYSEXIT feature.
    nr=Path(M['ntdll_selection']['path']).read_bytes();nb=M['ntdll_selection']['original_base'];ni=t.loaded(nr,nb)
    mapping(nb,len(ni));u.mem_write(nb,ni)
    target=0x40 if bad else 0x21003040;mapping(target,4);t.put(u,target,old)
    pd=0xc0300000+(target>>22)*4;pt=0xc0000000+((target>>10)&0x3ffffc)
    mapping(pd,4);mapping(pt,4);t.put(u,pd,0x1100007);t.put(u,pt,0x1100007)
    for n,v in enumerate((DONE,int(M['private_class'],16),target,desired,expected)):t.put(u,S+4*n,v)
    # Hardware-created INT 2E frame (Ring 3 -> Ring 0). The subsequent frame
    # construction, class/arguments copy and service call execute unmodified.
    hardware=KTOP-20
    for n,v in enumerate((M['query_return'],0x1b,flags,S,0x23)):t.put(u,hardware+4*n,v)
    saved={UC_X86_REG_EBX:0x12345678,UC_X86_REG_ESI:0x23456789,UC_X86_REG_EDI:0x3456789a,UC_X86_REG_EBP:0x456789ab}
    for r,v in saved.items():u.reg_write(r,v)
    u.reg_write(UC_X86_REG_EAX,0x97);u.reg_write(UC_X86_REG_EDX,S+4)
    u.reg_write(UC_X86_REG_ESP,hardware);u.reg_write(UC_X86_REG_EFLAGS,flags&~0x200)
    expected_prefix='6a00555356570fa0'  # push error, EBP, EBX, ESI, EDI, FS
    p=d.pefile.PE(str(k['path']));entry=ENTRY[k['name']]
    assert p.get_data(entry,8).hex()==expected_prefix,(k['name'],hex(entry),p.get_data(entry,8).hex())
    steps=[0];writes=[];end=[];gate_seen=[]
    def code(cpu,pc,size,_):
        if pc==DONE:end.append(pc);cpu.emu_stop();return
        if pc==base+k['memory_manager_rva']:raise AssertionError('Resident-RAM fixture must not invoke MM')
        if pc==base+k['gate_rva']:gate_seen.append(pc)
        steps[0]+=1
    def write(cpu,access,at,size,value,_):
        if target<=at<target+4:
            assert not cpu.reg_read(UC_X86_REG_EFLAGS)&0x200
            writes.extend(range(at,at+size))
    u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_WRITE,write)
    u.emu_start(base+entry,DONE+1,count=3000)
    assert end and gate_seen,(k['name'],hex(u.reg_read(UC_X86_REG_EIP)))
    assert u.reg_read(UC_X86_REG_CS)==0x1b and u.reg_read(UC_X86_REG_SS)==0x23
    assert u.reg_read(UC_X86_REG_ESP)==S+20 and u.reg_read(UC_X86_REG_EAX)==(0xc0000005 if bad else old)
    assert u.reg_read(UC_X86_REG_EFLAGS)==((flags|1) if bad else (flags&~1))
    assert t.get(u,target)==(old if bad else desired if old==expected else old)
    assert writes==([] if bad else list(range(target,target+4)))
    for r,v in saved.items():assert u.reg_read(r)==v
    return steps[0]


def errors():
    # Extend the completed resident-memory report without rerunning its cases.
    path=O/'syscall-return-tests.json';report=json.loads(path.read_text());assert report['status']=='PASS'
    cases=0
    for k in M['kernels']:
        assert any(x['name']==k['name'] and x['sha256']==k['sha256'] for x in report['kernels'])
        for base in (0x80400000,0x81400000):
            for flags in (0x202,0x203):run(k,base,0xc0000005,0xc0000005,1,flags,bad=True);cases+=1
    report['additional_real_error_returns']=cases
    report['error_eax_c0000005_returns_cf1_while_same_valid_data_returns_cf0']=True
    path.write_text(json.dumps(report,indent=2)+'\n')
    print('PASS',cases,'additional real error returns',flush=True)


def main():
    result=[];cases=0
    for k in M['kernels']:
        counts={}
        for base in (0x80400000,0x81400000):
            for old in (0,1,0xffffffff,0x80000000,0xc0000005,0x7fffffff):
                for matched in (False,True):
                    for flags in (0x202,0x203,0x602,0x603):
                        n=run(k,base,old,old if matched else old^0x80000000,0x12345678,flags)
                        counts['success' if matched else 'comparison_failed']=n;cases+=1
        result.append(dict(name=k['name'],sha256=k['sha256'],entry_rva=ENTRY[k['name']],actual_dispatch_and_return_instruction_counts=counts))
        print(k['name'],'real dispatcher/copy/IRETD/RET16 PASS',flush=True)
    report=dict(status='PASS',cases=cases,kernels=result,hardware_int_frame_and_boot_tables_are_fixtures=True,
                actual_pe_dispatch_copy_gate_helper_iret_and_ntdll_ret_executed=True,
                saved_user_carry_channel_survives_real_386_return_path=True,
                live_boot_tested=False,cycle_benchmark=False,vm_modified=False)
    (O/'syscall-return-tests.json').write_text(json.dumps(report,indent=2)+'\n')
    print('PASS',cases,flush=True)


if __name__=='__main__':main()
