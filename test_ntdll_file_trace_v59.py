"""Native syscall fallback ABI tests; INT 2Eh is an explicit kernel test double."""
import json,struct
from perf_storage_v59 import OUT,sha
from portable_arithmetic_proofs_v56 import dependency
pefile=dependency('pefile');uc=dependency('unicorn')
from unicorn.x86_const import *

def main():
    folder=OUT/'persistence/ntdll-trace-staged';m=json.loads((folder/'manifest.json').read_text());assert sha(folder/'ntdll.dll')==m['output_SHA256'];rows=[]
    for base in [m['image_base'],0x10000000,0x65000000]:
        pe=pefile.PE(str(folder/'ntdll.dll'));pe.relocate_image(base);image=pe.get_memory_mapped_image()
        for s in m['sites']:
            for status in [0,0xc0000022]:
                u=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
                for at,size in [(base,(len(image)+4095)&~4095),(0x70000000,0x10000),(0x50000000,4096),(0x30000000,0x10000),(0,4096)]:u.mem_map(at,size)
                u.mem_write(base,image);put=lambda a,v:u.mem_write(a,struct.pack('<I',v));put(0x20,123);put(0x24,456);payload=0x30000000;path=r'\??\C:\WINNT.1\SYSTEM32\NTOSKRNL.EXE'.encode('utf-16le');u.mem_write(payload+0x100,path+b'\0\0');put(payload,0x444);put(payload+0x20,24);put(payload+0x28,payload+0x40);u.mem_write(payload+0x40,struct.pack('<HHI',len(path),len(path)+2,payload+0x100));put(payload+0x208,len(path));u.mem_write(payload+0x20c,path)
                argc=s['argc'];ident=s['id'];args=[0x11110000+n for n in range(argc)]
                if ident in [1,2]:args[0]=payload;args[2]=payload+0x20
                if ident in [3,4,6]:args[0]=0x444;put(base+m['log_RVA']+64,0x444)
                if ident==4:args[2]=payload+0x200;args[4]=10
                if ident==5:args[0]=payload+0x20
                sp=0x70008000;u.mem_write(sp,struct.pack('<'+'I'*(argc+1),0x50000000,*args));u.reg_write(UC_X86_REG_ESP,sp);u.reg_write(UC_X86_REG_EFLAGS,0x646)
                saved={UC_X86_REG_EBP:0x12345678,UC_X86_REG_EBX:0x23456789,UC_X86_REG_ESI:0x34567890,UC_X86_REG_EDI:0x45678901}
                for reg,v in saved.items():u.reg_write(reg,v)
                calls=[]
                def interrupt(cpu,number,unused):
                    assert number==0x2e and cpu.reg_read(UC_X86_REG_EAX)==s['syscall'];actual=struct.unpack('<'+'I'*argc,cpu.mem_read(cpu.reg_read(UC_X86_REG_EDX),argc*4));assert actual==tuple(args);assert cpu.reg_read(UC_X86_REG_EFLAGS)==0x646;calls.append(actual);cpu.reg_write(UC_X86_REG_EAX,status);cpu.reg_write(UC_X86_REG_ECX,0xaabbccdd);cpu.reg_write(UC_X86_REG_EDX,0x11223344);cpu.reg_write(UC_X86_REG_EFLAGS,0x693)
                u.hook_add(uc.UC_HOOK_INTR,interrupt);u.emu_start(base+s['export_RVA'],0x50000000,count=20000)
                assert len(calls)==1 and u.reg_read(UC_X86_REG_ESP)==sp+4+argc*4 and u.reg_read(UC_X86_REG_EFLAGS)==0x693 and u.reg_read(UC_X86_REG_EAX)==status
                assert u.reg_read(UC_X86_REG_ECX)==0xaabbccdd and u.reg_read(UC_X86_REG_EDX)==0x11223344
                for reg,v in saved.items():assert u.reg_read(reg)==v
                count=int.from_bytes(u.mem_read(base+m['log_RVA']+20,4),'little');expected=int(status==0 or ident in [3,4,6]);assert count==expected
                if count:assert struct.unpack('<6I',u.mem_read(base+m['log_RVA']+4096,24))==(1,ident,123,456,status,0x50000000)
                rows.append(dict(base=hex(base),api=s['api'],status=hex(status),passed=True))
    report=dict(status='PASS',cases=len(rows),rows=rows,output_SHA256=m['output_SHA256'],kernel_syscall_simulated=True,guest_tested=False,not_installed=True);(folder/'tests.json').write_text(json.dumps(report,indent=2));print('PASS',len(rows),'native-entry relocation/ABI tests; no Windows installation')

if __name__=='__main__':main()
