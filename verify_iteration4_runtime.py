"""Verify resident shim and genuine CPU fields from the successful guest capture."""
from pathlib import Path
import sys,struct,json,hashlib
R=Path(__file__).resolve().parent;sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pefile
ram=(R/'reports/v4-wait-13792/guest-ram.bin').read_bytes();u=lambda p:struct.unpack_from('<I',ram,p)[0]
def phys(v):
 d=u(0x30000+(v>>22)*4);assert d&1
 t=u((d&~4095)+((v>>12)&1023)*4);assert t&1
 return (t&~4095)+(v&4095)
def readv(v,n):
 out=bytearray()
 while n:
  step=min(n,4096-(v&4095));p=phys(v);out.extend(ram[p:p+step]);v+=step;n-=step
 return bytes(out)
man=json.loads((R/'installer-v4/ntkrnlmp.exe.manifest.json').read_text());payload=(R/'installer-v4/ntkrnlmp.exe').read_bytes();p=pefile.PE(data=payload);base=0x80400000
ex={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
family=readv(0xffdff138,1)[0];number=readv(base+ex['KeNumberProcessors'],1)[0];assert (family,number)==(3,1)
shim=readv(base+man['shim_rva'],man['shim_size']);assert shim==(R/'installer-v4/ntkrnlmp.exe.shim.bin').read_bytes()
hook=readv(base+man['config']['hook'],6);assert hook==p.get_data(man['config']['hook'],6)
assert base+man['config']['hook']+5+struct.unpack_from('<i',hook,1)[0]==base+man['shim_rva']
retained=next(s for s in p.sections if s.Name.rstrip(b'\0')==b'.386fix');assert retained.Characteristics&0x20000000 and not retained.Characteristics&0x02000000
assert man['shim_rva']+man['shim_size']<p.OPTIONAL_HEADER.DATA_DIRECTORY[5].VirtualAddress
wait=json.loads((R/'reports/iteration4-keyboard-wait.json').read_text());stats=wait['stats'];assert stats['xadd']>100000 and stats['cmpxchg']>45000 and stats['native_fallback']==0 and stats['native_page_fault']==2
report=dict(pid=13792,kpcr_cpu_family=family,ke_number_processors=number,loaded_kernel_base=hex(base),hook_bytes=hook.hex(),resident_shim_sha256=hashlib.sha256(shim).hexdigest(),resident_shim_matches_built_code=True,shim_retained_before_relocations=True,instructions_xadd=stats['xadd'],instructions_cmpxchg=stats['cmpxchg'],instructions_bswap=stats['bswap'],native_page_fault_retries=2,unhandled_instructions=0,kernel_bugcheck_data=wait['kernel_bugcheck_data'],guest_waiting_for_keyboard=True,menu_screenshot_verified=False,installation_complete=False,scope='Actual 86Box Am386DX40 execution through initialization and user-mode setup startup. BSWAP covered by differential tests; no runtime BSWAP hit observed at this stage.')
(R/'reports/iteration4-runtime-verification.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
vm_path=R/'reports/iteration4-vm.json';vm=json.loads(vm_path.read_text());vm.update(pid=13792,observed_stage='setupdd-keyboard-wait',kernel_shim_executed=True,user_mode_fault_bypassed=True,native_page_fault_retries=2,installation_complete=False,evidence='reports/iteration4-runtime-verification.json');vm_path.write_text(json.dumps(vm,indent=2))
boot_path=R/'reports/iteration4-direct-boot.json';boot=json.loads(boot_path.read_text());boot.update(boot_not_yet_verified=False,direct_setupldr_boot_verified=True);boot_path.write_text(json.dumps(boot,indent=2))
