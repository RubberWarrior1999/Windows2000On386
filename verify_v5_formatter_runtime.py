"""Verify the retained shim and resident AUTOFMT image in the saved guest RAM."""
from pathlib import Path
import json,sys,struct,hashlib
R=Path(__file__).resolve().parent;sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pefile
label='v5-formatting-11992';ram=(R/'reports'/label/'guest-ram.bin').read_bytes()
u=lambda a:struct.unpack_from('<I',ram,a)[0]
def phys(v,pd=0x30000):
 d=u(pd+4*(v>>22));assert d&1 and not d&0x80
 t=u((d&0xfffff000)+4*((v>>12)&1023));assert t&1
 a=(t&0xfffff000)+(v&4095);assert a<len(ram);return a
def readv(v,n,pd=0x30000):
 out=bytearray()
 while n:
  step=min(n,4096-(v&4095));a=phys(v,pd);out.extend(ram[a:a+step]);v+=step;n-=step
 return bytes(out)
man=json.loads((R/'installer-v5/ntkrnlmp.exe.manifest.json').read_text());p=pefile.PE(str(R/'installer-v5/ntkrnlmp.exe'))
ex={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name};base=0x80400000
family=readv(0xffdff138,1)[0];count=readv(base+ex['KeNumberProcessors'],1)[0];assert (family,count)==(3,1)
shim=readv(base+man['shim_rva'],man['shim_size']);assert shim==(R/'installer-v5/ntkrnlmp.exe.shim.bin').read_bytes()
hook=readv(base+man['config']['hook'],6);assert hook==p.get_data(man['config']['hook'],6)
stats=dict(zip(man['stats_fields'],struct.unpack_from('<11I',ram,0x400000+man['stats_rva'])))
assert stats['first_native_eip']==stats['native_fallback']==0
fmt=pefile.PE(str(R/'expanded/autofmt.exe'));matches=[]
for pd in range(0,len(ram),4096):
 try:
  b=readv(0x1000000,4096,pd)
  if b[:2]!=b'MZ':continue
  live=pefile.PE(data=b,fast_load=True)
  if (live.OPTIONAL_HEADER.SizeOfImage,live.OPTIONAL_HEADER.CheckSum,live.FILE_HEADER.TimeDateStamp)!=(fmt.OPTIONAL_HEADER.SizeOfImage,fmt.OPTIONAL_HEADER.CheckSum,fmt.FILE_HEADER.TimeDateStamp):continue
  code=readv(0x100961d,16,pd);assert code==fmt.get_data(0x961d,16)
  matches.append(dict(page_directory=hex(pd),opcode_va='0x0100961d',opcode_physical=hex(phys(0x100961d,pd)),bytes=code.hex()))
 except (AssertionError,struct.error,pefile.PEFormatError,IndexError):continue
assert matches,'Expected resident formatter not found'
report=dict(pid=11992,capture=label,kpcr_cpu_family=family,processors=count,resident_shim_sha256=hashlib.sha256(shim).hexdigest(),resident_shim_matches_build=True,hook_bytes=hook.hex(),stats=stats,formatter_image_header_and_code_matches=matches,format_progress_observed_percent=48,format_finished=False,installation_complete=False)
(R/'reports/iteration5-formatter-runtime.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
