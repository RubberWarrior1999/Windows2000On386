"""Bounded, local replacement of the failed abstract step. Keep v1 intact."""
from pathlib import Path
import sys,hashlib,importlib
D=Path(__file__).resolve().parent
R=D.parents[2];sys.path.insert(0,str(R))
from portable_arithmetic_proofs_v56 import dependency
def model(raw,z):
    assert raw.hex()=='2403f6d81bc083e00c83c070'
    eax=z.BitVec('eax',32)
    # AND AL,3; NEG AL; SBB EAX,EAX; AND EAX,12; ADD EAX,112
    a=z.Extract(7,0,eax)&3
    neg=z.Concat(z.Extract(31,8,eax),-a)
    cf=z.If(a!=0,z.BitVecVal(1,32),z.BitVecVal(0,32))
    val=((neg-neg-cf)&12)+112
    u=dependency('unicorn');x=importlib.import_module('unicorn.x86_const')
    m=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);m.mem_map(0x1000,4096);m.mem_write(0x1000,raw)
    count=0
    for hi in [0,0x80000000,0xffffff00,0x12345600]:
        for lo in range(256):
            for fl in [2,0x8d7]:
                m.reg_write(x.UC_X86_REG_EAX,hi|lo);m.reg_write(x.UC_X86_REG_EFLAGS,fl)
                m.emu_start(0x1000,0x1000+len(raw),count=5)
                assert m.reg_read(x.UC_X86_REG_EIP)==0x1000+len(raw)
                assert m.reg_read(x.UC_X86_REG_EAX)==(124 if lo&3 else 112)
                count+=1
    return dict(regs={'eax':val},cases=count)
source=R/'prove_xchg_file_allocation_v67.py'
old=source.read_text(encoding='utf8')
assert source.read_bytes()==(D.parent/'existing-XCHG-File-allocation-contract/analysis-source.py').read_bytes()
def change(before,after):
    global old
    assert old.count(before)==1
    old=old.replace(before,after)
change("OUT/'existing-XCHG-File-allocation-contract'","D/'allocation-r2'")
change("scalar=v.s.execute(size_bytes);assert not scalar['events']","scalar=model(size_bytes,v.z)")
change("source_kernel_SHA256=digest","size_test_count=scalar['cases'],size_hex=size_bytes.hex(),v1_sha=sha(source),source_kernel_SHA256=digest")
exec(compile(old,str(source)+'-r2','exec'))
