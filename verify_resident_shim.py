"""Verify exact resident compatibility code and CPU identity from saved RAM."""
from pathlib import Path
import sys,struct,json,hashlib
R=Path(__file__).resolve().parent;sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pefile
N=int(sys.argv[1]);pid=int(sys.argv[2]);label=sys.argv[3]
kernel_name=sys.argv[4] if len(sys.argv)>4 else 'ntkrnlmp.exe'
assert kernel_name in ('ntkrnlmp.exe','ntoskrnl.exe')
ram=(R/'reports'/label/'guest-ram.bin').read_bytes();u=lambda a:struct.unpack_from('<I',ram,a)[0]
def phys(v):
 d=u(0x30000+4*(v>>22));assert d&1 and not d&0x80
 t=u((d&0xfffff000)+4*((v>>12)&1023));assert t&1
 a=(t&0xfffff000)+(v&4095);assert a<len(ram);return a
def readv(v,n):
 out=bytearray()
 while n:
  step=min(n,4096-(v&4095));a=phys(v);out.extend(ram[a:a+step]);v+=step;n-=step
 return bytes(out)
man=json.loads((R/f'installer-v{N}/{kernel_name}.manifest.json').read_text());p=pefile.PE(str(R/f'installer-v{N}/{kernel_name}'));base=0x80400000
ex={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
family=readv(0xffdff138,1)[0];number=readv(base+ex['KeNumberProcessors'],1)[0];assert (family,number)==(3,1)
shim=readv(base+man['shim_rva'],man['shim_size']);assert shim==(R/f'installer-v{N}/{kernel_name}.shim.bin').read_bytes()
hook=readv(base+man['config']['hook'],6);assert hook==p.get_data(man['config']['hook'],6)
assert base+man['config']['hook']+5+struct.unpack_from('<i',hook,1)[0]==base+man['shim_rva']
stats=dict(zip(man['stats_fields'],struct.unpack('<11I',readv(base+man['stats_rva'],44))))
diagnostic_detours=[]
for patch in man.get('diagnostic_cr4_patches',[]):
 site=patch['site_rva'];n=len(bytes.fromhex(patch['original_bytes']))
 actual=readv(base+site,n);assert actual==p.get_data(site,n)
 assert actual[0]==0xe9 and site+5+struct.unpack_from('<i',actual,1)[0]==patch['thunk_rva']
 diagnostic_detours.append(dict(role=patch['role'],site_rva=hex(site),verified=True))
bug=list(struct.unpack('<5I',readv(base+ex['KiBugCheckData'],20)))
assert stats['xadd']>0 and stats['cmpxchg']>0 and stats['native_fallback']==0 and bug==[0]*5
report=dict(pid=pid,capture=label,kernel=kernel_name,kpcr_cpu_family=family,processors=number,resident_shim_matches_build=True,resident_shim_sha256=hashlib.sha256(shim).hexdigest(),hook_bytes=hook.hex(),stats=stats,kernel_bugcheck_data=bug,installation_complete=False,installed_boot_validated=False)
if diagnostic_detours:report['diagnostic_cr4_detours']=diagnostic_detours
if 'cow_pf_call_rva' in man:
 site=man['cow_pf_call_rva'];actual=readv(base+site,5)
 assert actual==p.get_data(site,5) and actual[0]==0xe8
 assert site+5+struct.unpack_from('<i',actual,1)[0]==man['cow_wrapper_rva']
 report['native_cow_call_detour_verified']=True
suffix='-up' if kernel_name=='ntoskrnl.exe' else ''
(R/f'reports/iteration{N}-resident-shim{suffix}.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
