"""Bind W2K WIN32K instruction coverage to the observed installed image."""
from pathlib import Path
import sys,json,hashlib
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pefile
from build_kernel_386 import collect
data=(R/'reports/v8-installed-bsod-8788/win32k.sys').read_bytes()
sha=hashlib.sha256(data).hexdigest()
assert sha=='414cc2568ba7f11fa58490060c947477f44d6218e6c52e01deea1bbe8a364a92'
assert data==(R/'expanded/uniproc/win32k.sys').read_bytes()
dest=R/'expanded/win32k.sys';assert not dest.exists();dest.write_bytes(data)
p=pefile.PE(data=data);assert p.verify_checksum()
items,rejected=collect(p);assert not rejected and len(items)==48
assert any(x['rva']==0x73d63 and x['bytes']=='f00fc101' for x in items)
record=dict(name='win32k.sys',sha256=sha,image_size=p.OPTIONAL_HEADER.SizeOfImage,checksum=p.OPTIONAL_HEADER.CheckSum,preferred_base=p.OPTIONAL_HEADER.ImageBase,items=items,rejected=rejected)
(R/'reports/iteration9-win32k-catalog.json').write_text(json.dumps([record],indent=2))
print('WIN32K validated:',len(items),'sites',sha)
