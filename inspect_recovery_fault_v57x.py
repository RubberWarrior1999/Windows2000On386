"""Read-only STOPBE diagnosis from the exact native-control kernel and RAM."""
import hashlib,json,struct
from pathlib import Path
from portable_arithmetic_proofs_v56 import dependency
from recover_windows_v57x import O,R,FAT16,VM
def main():
    raw=(R/'reports/v57x-recovery-native8/guest-ram.bin').read_bytes();pefile=dependency('pefile');cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32)
    pe=pefile.PE(str(O/'kernel-source.exe'));u=lambda at:struct.unpack_from('<I',raw,at)[0]
    def read(va,n):
        out=b''
        while n:
            pde=u(0x30000+(va>>22)*4);assert pde&1
            pte=u((pde&0xfffff000)+((va>>12)&1023)*4);assert pte&1;physical=(pte&0xfffff000)+(va&4095)
            count=min(n,4096-(va&4095));out+=raw[physical:physical+count];va+=count;n-=count
        return out
    base=0x80400000;exports={x.name.decode():base+x.address for x in pe.DIRECTORY_ENTRY_EXPORT.symbols if x.name};bug=struct.unpack('<5I',read(exports['KiBugCheckData'],20));trap=bug[3]
    words=struct.unpack('<40I',read(trap,160));print('KERNEL',hashlib.sha256((O/'kernel-source.exe').read_bytes()).hexdigest(),len((O/'kernel-source.exe').read_bytes()))
    print('BUGCHECK',[hex(x) for x in bug]);print('TRAP',[(hex(n*4),hex(value)) for n,value in enumerate(words)])
    target=bug[1];rva=target-base;print('TARGET SECTION',[(s.Name.decode(errors='replace'),hex(s.Characteristics)) for s in pe.sections if s.VirtualAddress<=rva<s.VirtualAddress+s.Misc_VirtualSize])
    print('TARGET FILE',pe.get_data(rva-16,48).hex());print('TARGET RAM',read(target-16,48).hex())
    for offset in [0x64,0x68]:
        eip=words[offset//4]
        try:
            blob=read(eip,48);print('POSSIBLE EIP',hex(offset),hex(eip))
            for i in md.disasm(blob,eip):print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
        except (AssertionError,struct.error):pass
    fs=FAT16(VM/'disk.img')
    try:
        print('CORE FILES',[(name,len(fs.content(name)),hashlib.sha256(fs.content(name)).hexdigest()) for name in ['/WINNT.1/SYSTEM32/NTOSKRNL.EXE','/WINNT.1/SYSTEM32/WIN32K.SYS','/WINNT.1/SYSTEM32/DRIVERS/FLTMGR.SYS','/WINNT.1/SYSTEM32/HAL.DLL'] if name in fs.files])
    finally:fs.close()
if __name__=='__main__':main()
