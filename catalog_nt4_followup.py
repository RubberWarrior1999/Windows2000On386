"""Audit NT4's affected module set against exact W2K installed/CD variants."""
from pathlib import Path
import sys,json,hashlib,collections
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'xp486-cpuid/tools/python'),str(R.parent/'nt4-386-audit')]
import pefile
from inspect_installed_boot import FAT16
from build_kernel_386 import collect
fs=FAT16(R/'vm/windows2000-386-v9/windows2000-v9-2gb.img')
paths=['ntdll.dll','uniproc/ntdll.dll','kernel32.dll','uniproc/kernel32.dll','csrsrv.dll','advapi32.dll','win32k.sys','vga.dll','videoprt.sys','ntfs.sys','ksecdd.sys']
extra=[];audit=[]
for path in paths:
 data=(R/'expanded'/path).read_bytes();p=pefile.PE(data=data);assert p.verify_checksum()
 items,rejected=collect(p);name=Path(path).name
 guest='/WINNT.1/SYSTEM32/'+('DRIVERS/' if name in ('ntfs.sys','videoprt.sys','ksecdd.sys') else '')+name.upper()
 installed=fs.content(guest)
 digest=hashlib.sha256(data).hexdigest()
 record=dict(name=name,source_path=path,sha256=digest,image_size=p.OPTIONAL_HEADER.SizeOfImage,checksum=p.OPTIONAL_HEADER.CheckSum,preferred_base=p.OPTIONAL_HEADER.ImageBase,items=items,rejected=rejected)
 if path.startswith('uniproc/'):extra.append(record)
 audit.append(dict(name=name,source_path=path,sha256=digest,installed_match=data==installed,installed_sha256=hashlib.sha256(installed).hexdigest(),instructions=dict(collections.Counter(x['op'] for x in items)),rejected=rejected))
# Audit WINSRV too: the latest visible error names it even though it exists.
data=fs.content('/WINNT.1/SYSTEM32/WINSRV.DLL');fs.close()
dest=R/'expanded/winsrv.dll'
if dest.exists():assert dest.read_bytes()==data
else:dest.write_bytes(data)
assert data==(R/'reports/iteration10-winsrv-source/winsrv.dll').read_bytes()
p=pefile.PE(data=data);items,rejected=collect(p)
extra.append(dict(name='winsrv.dll',source_path='winsrv.dll',sha256=hashlib.sha256(data).hexdigest(),image_size=p.OPTIONAL_HEADER.SizeOfImage,checksum=p.OPTIONAL_HEADER.CheckSum,preferred_base=p.OPTIONAL_HEADER.ImageBase,items=items,rejected=rejected))
audit.append(dict(name='winsrv.dll',source_path='winsrv.dll',installed_match=True,original_iso_uniproc_match=True,source_checksum_valid=p.verify_checksum(),sha256=hashlib.sha256(data).hexdigest(),instructions=dict(collections.Counter(x['op'] for x in items)),rejected=rejected))
(R/'reports/iteration10-additional-catalog.json').write_text(json.dumps(extra,indent=2))
(R/'reports/iteration10-nt4-coverage-audit.json').write_text(json.dumps(audit,indent=2))
catalog=json.loads((R/'reports/module-instruction-catalog.json').read_text())+extra
seen={};conflicts=[];duplicates=0
for mod in catalog:
 if mod['name'] not in ('ntdll.dll','kernel32.dll','winsrv.dll','csrsrv.dll'):continue
 for x in mod['items']:
  ip=mod['preferred_base']+x['rva']
  if ip in seen:
   if seen[ip]['bytes']!=x['bytes']:conflicts.append((hex(ip),seen[ip],x))
   else:duplicates+=1
  seen[ip]=x
print(json.dumps(audit,indent=2));print('Identical duplicate sites',duplicates,'conflicts',conflicts)
assert not conflicts,'Different variants at same IP need guarded alternate dispatch'
