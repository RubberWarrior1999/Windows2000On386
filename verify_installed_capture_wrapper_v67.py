"""Check the compiled measurement wrapper independently against direct CPU state."""
import hashlib
import importlib
import json
import struct
from pathlib import Path
from portable_arithmetic_proofs_v56 import dependency
from recover_windows_v57x import FAT16
from v67_common import BASE,OUT,admit,sha


def main():
    out=OUT/'installed-msvcrt-functional';dest=out/'wrapper-independent-check.json'
    assert not dest.exists();admit(1<<20)
    b=json.loads((out/'build.json').read_text());assert sha(b['executable'])==b['exe_sha256']
    pefile,uc=dependency('pefile'),dependency('unicorn');x=importlib.import_module('unicorn.x86_const')
    payload=pefile.PE(b['executable']);fs=FAT16(BASE/'disk.img')
    try:raw=fs.content('/WINNT.1/SYSTEM32/MSVCRT.DLL')
    finally:fs.close()
    assert hashlib.sha256(raw).hexdigest()==b['installed_source_SHA256'];dll=pefile.PE(data=raw)
    mapper=0x78001f14;ret=0x2000000;stack=0x1000000;sp=stack+0x10000;output=stack+0x18004
    reg=[x.UC_X86_REG_EAX,x.UC_X86_REG_EBX,x.UC_X86_REG_ECX,x.UC_X86_REG_EDX,x.UC_X86_REG_ESI,x.UC_X86_REG_EDI,x.UC_X86_REG_EBP]
    initial=[0x11223344,0x22334455,0x33445566,0x44556677,0x55667788,0x66778899,0x778899aa]
    wrapper=json.loads((out/'capture-wrapper-disassembly.json').read_text())[0]['VA']
    def machine():
        m=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_32)
        for pe in [payload,dll]:
            im=pe.get_memory_mapped_image();m.mem_map(pe.OPTIONAL_HEADER.ImageBase,(len(im)+4095)&~4095);m.mem_write(pe.OPTIONAL_HEADER.ImageBase,im)
        m.mem_map(stack,0x20000);m.mem_map(ret,4096);return m
    w,d=machine(),machine();code=bytes.fromhex(json.loads((OUT/'installed-msvcrt-fullstate-adaptation/candidate.json').read_text())['code'])
    records=[]
    for variant in [0,1]:
        if variant:
            w.mem_write(mapper,code);d.mem_write(mapper,code)
        for word in [0,1,0x2,0x027f,0x037f,0x0b7f,0x0f7f,0xffff,0xdead0000,0xdead0f7f,0xffffffff]:
            seed=(0x13579bdf+word)&0xffffffff
            for r,val in zip(reg,initial):w.reg_write(r,val)
            w.reg_write(x.UC_X86_REG_ESP,sp);w.reg_write(x.UC_X86_REG_EFLAGS,0x246)
            frame=struct.pack('<5I',ret,mapper,word,seed,output);w.mem_write(sp,frame);w.mem_write(output-4,b'\xa5'*44)
            w.emu_start(wrapper,ret,count=1000)
            got=list(struct.unpack('<9I',w.mem_read(output,36)))
            assert w.reg_read(x.UC_X86_REG_ESP)==sp+4
            assert [w.reg_read(r) for r in reg]==initial
            assert w.reg_read(x.UC_X86_REG_EFLAGS)==0x246
            assert w.mem_read(sp,20)==frame
            assert w.mem_read(output-4,4)==b'\xa5'*4 and w.mem_read(output+36,4)==b'\xa5'*4
            for r in reg:d.reg_write(r,seed)
            d.reg_write(x.UC_X86_REG_ESP,sp-0x2000);d.reg_write(x.UC_X86_REG_EFLAGS,0x202)
            d.mem_write(sp-0x2000,struct.pack('<2I',ret,word));d.emu_start(mapper,ret,count=1000)
            expected=[d.reg_read(r) for r in [x.UC_X86_REG_EDI,x.UC_X86_REG_ESI,x.UC_X86_REG_EBP]]+[0]+[d.reg_read(r) for r in [x.UC_X86_REG_EBX,x.UC_X86_REG_EDX,x.UC_X86_REG_ECX,x.UC_X86_REG_EAX,x.UC_X86_REG_EFLAGS]]
            assert d.reg_read(x.UC_X86_REG_ESP)==sp-0x2000+4
            assert all(not ((a^b)&(~0x10 if n==8 else 0xffffffff)) for n,(a,b) in enumerate(zip(got,expected)))
            records.append(dict(variant=variant,argument=word,stack_balanced=True,caller_registers_flags_restored=True,capture_matches_direct_state=True))
    result=dict(status='COMPILED_WRAPPER_MATCHES_INDEPENDENT_DIRECT_STATE_AND_PRESERVES_CALLER',
                executable_SHA256=b['exe_sha256'],analysis_source_SHA256=sha(Path(__file__)),
                records=records,records_completed=len(records),VM_started=False,
                not_a_Windows_or_ring3_recovery_certificate=True)
    dest.write_text(json.dumps(result,indent=2));print(result['status'],len(records))
    return result


if __name__=='__main__':main()
