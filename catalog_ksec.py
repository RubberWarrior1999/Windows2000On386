"""Validate installed KSecDD against ISO source and catalogue exact instruction sites."""
from pathlib import Path
import sys,io,json,hashlib,subprocess
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'nt4-386-audit'),str(R.parent/'xp486-cpuid/tools/python')]
from inspect_installed_boot import FAT16
import pycdlib,pefile
from build_kernel_386 import collect
out=R/'reports/iteration8-ksec-source';out.mkdir()
cd=pycdlib.PyCdlib();cd.open(str(R.parent/'Windows 2000 - 386 installer v7 experimental.iso'))
b=io.BytesIO();cd.get_file_from_iso_fp(b,iso_path='/I386/KSECDD.SY_');cd.close()
(out/'ksecdd.sy_').write_bytes(b.getvalue())
subprocess.run(['C:/Windows/System32/expand.exe','-r',str(out/'ksecdd.sy_'),str(out)],check=True)
data=(out/'ksecdd.sys').read_bytes()
fs=FAT16(R/'vm/windows2000-386-v7/windows2000-v7-2gb.img')
assert fs.content('/WINNT.1/SYSTEM32/DRIVERS/KSECDD.SYS')==data;fs.close()
assert not (R/'expanded/ksecdd.sys').exists();(R/'expanded/ksecdd.sys').write_bytes(data)
p=pefile.PE(data=data);items,rejected=collect(p)
observed=next(x for x in items if x['rva']==0xa013)
assert observed['bytes']=='0fb111' and observed['op']=='cmpxchg'
mod=dict(name='ksecdd.sys',sha256=hashlib.sha256(data).hexdigest(),image_size=p.OPTIONAL_HEADER.SizeOfImage,checksum=p.OPTIONAL_HEADER.CheckSum,preferred_base=p.OPTIONAL_HEADER.ImageBase,items=items,rejected=rejected)
(R/'reports/iteration8-ksec-catalog.json').write_text(json.dumps([mod],indent=2))
print(json.dumps(mod,indent=2))
