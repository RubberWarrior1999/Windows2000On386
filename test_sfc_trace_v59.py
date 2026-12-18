"""Execute relocated trace calls: ABI, native status/flags, paths, bounded logs."""
import json,struct,hashlib
from build_sfc_trace_v59 import OUT,pefile,APIS
from portable_arithmetic_proofs_v56 import dependency
uapi=dependency('unicorn')
from unicorn.x86_const import *

def main():
    manifest=json.loads((OUT/'manifest.json').read_text());raw=(OUT/'sfc.dll').read_bytes();assert hashlib.sha256(raw).hexdigest()==manifest['output_SHA256'];rows=[]
    for base in [0x76980000,0x60000,0x65000000]:
        pe=pefile.PE(data=raw);pe.relocate_image(base);image=pe.get_memory_mapped_image()
        for site in manifest['sites']:
            for native_status in [0,0xc0000022]:
                u=uapi.Uc(uapi.UC_ARCH_X86,uapi.UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
                for start,size in [(base,(len(image)+4095)&~4095),(0x70000000,0x10000),(0x50000000,4096),(0x30000000,0x10000),(0,4096)]:u.mem_map(start,size)
                u.mem_write(base,image)
                put=lambda addr,value:u.mem_write(addr,struct.pack('<I',value))
                put(0x20,123);put(0x24,456);payload=0x30000000;name=(r'\??\C:\WINNT.1\SYSTEM32\NTOSKRNL.EXE').encode('utf-16le');u.mem_write(payload+0x100,name+b'\0\0')
                put(payload,0x444);put(payload+0x20,24);put(payload+0x28,payload+0x40);u.mem_write(payload+0x40,struct.pack('<HHI',len(name),len(name)+2,payload+0x100))
                put(payload+0x200,0);put(payload+0x208,len(name));u.mem_write(payload+0x20c,name)
                put(payload+0x300,0x2c);put(payload+0x314,1);put(payload+0x318,payload+0x340);put(payload+0x344,payload+0x100)
                ident,argc=APIS[site['api']];args=[0x11110000+n for n in range(argc)]
                if ident in [1,2]:args[0]=payload;args[2]=payload+0x20
                if ident in [3,4,6]:args[0]=0x444;put(base+manifest['log_RVA']+64,0x444)
                if ident==4:args[2]=payload+0x200;args[4]=10
                if ident==5:args[0]=payload+0x20
                if ident==7:args[2]=payload+0x300
                sp=0x70008000;u.mem_write(sp,struct.pack('<'+'I'*argc,*args));put(base+manifest['imports'][site['api']],0x50000000)
                regs={UC_X86_REG_EBP:0x12345678,UC_X86_REG_EBX:0x98765432,UC_X86_REG_ESI:0x55555555,UC_X86_REG_EDI:0x66666666};native_calls=[]
                for reg,val in regs.items():u.reg_write(reg,val)
                u.reg_write(UC_X86_REG_EFLAGS,0x646);u.reg_write(UC_X86_REG_ESP,sp)
                def native(cpu,address,size,unused):
                    stack=cpu.reg_read(UC_X86_REG_ESP);actual=struct.unpack('<'+'I'*argc,cpu.mem_read(stack+4,4*argc));assert actual==tuple(args)
                    assert cpu.reg_read(UC_X86_REG_EFLAGS)==0x646
                    native_calls.append(actual);ret=int.from_bytes(cpu.mem_read(stack,4),'little');cpu.reg_write(UC_X86_REG_EAX,native_status);cpu.reg_write(UC_X86_REG_ECX,0xaabbccdd);cpu.reg_write(UC_X86_REG_EDX,0x11223344);cpu.reg_write(UC_X86_REG_EFLAGS,0x693);cpu.reg_write(UC_X86_REG_ESP,stack+4+4*argc);cpu.reg_write(UC_X86_REG_EIP,ret)
                u.hook_add(uapi.UC_HOOK_CODE,native,begin=0x50000000,end=0x50000000)
                history=[]
                def trace(cpu,address,size,unused):
                    history.append((hex(address-base),*[hex(cpu.reg_read(reg)) for reg in [UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_ESI,UC_X86_REG_EDI]]))
                u.hook_add(uapi.UC_HOOK_CODE,trace,begin=base+manifest['logger_RVA'],end=base+manifest['logger_RVA']+4095)
                u.emu_start(base+site['rva'],base+site['rva']+6,count=20000)
                assert len(native_calls)==1 and u.reg_read(UC_X86_REG_ESP)==sp+4*argc
                for reg,val in regs.items():assert u.reg_read(reg)==val
                assert u.reg_read(UC_X86_REG_EAX)==native_status and u.reg_read(UC_X86_REG_ECX)==0xaabbccdd and u.reg_read(UC_X86_REG_EDX)==0x11223344 and u.reg_read(UC_X86_REG_EFLAGS)==0x693
                log=base+manifest['log_RVA'];count=int.from_bytes(u.mem_read(log+20,4),'little');expected=1 if native_status==0 or ident in [3,4,6,7] else 0;assert count==expected,(site,count,expected,history[-12:])
                assert bytes(u.mem_read(log+16,4))==bytes(4)
                if count:
                    record=bytes(u.mem_read(log+4096,512));assert struct.unpack_from('<6I',record)==(1,ident,123,456,native_status,base+site['rva']+5)
                    assert struct.unpack_from('<'+'I'*argc,record,28)==tuple(args)
                    if ident in [1,2,5,7] or ident==4 and native_status==0:assert record[80:80+len(name)]==name
                rows.append(dict(base=hex(base),RVA=hex(site['rva']),api=site['api'],native_status=hex(native_status),passed=True))
    report=dict(status='PASS',cases=len(rows),results=rows,output_SHA256=manifest['output_SHA256'],native_APIs_mocked=True,guest_execution_certified=False,scope='Argument order, exactly one native call, return value, final GPR/flags, incoming flags, stdcall stack, exact trace strings and native failure passthrough. Does not certify OS scheduling, arbitrary pointer validity, or protection decisions.')
    (OUT/'tests.json').write_text(json.dumps(report,indent=2));print('PASS',len(rows),'relocated call/return and trace cases')

if __name__=='__main__':main()
