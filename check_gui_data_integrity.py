"""Compare saved catalog tables and resident executable bytes to installed files."""
from pathlib import Path
import sys,struct,json,collections,hashlib
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'nt4-386-audit'),str(R.parent/'xp486-cpuid/tools/python')]
from inspect_installed_boot import FAT16
import pefile
def reader(ram,pd=0x18ab000):
 def read(v,n):
  result=b''
  while n:
   d=struct.unpack_from('<I',ram,pd+4*(v>>22))[0];assert d&1 and not d&128
   t=struct.unpack_from('<I',ram,(d&~4095)+4*((v>>12)&1023))[0];assert t&1
   k=min(n,4096-(v&4095));a=(t&~4095)+(v&4095);assert a+k<=len(ram)
   result+=ram[a:a+k];v+=k;n-=k
  return result
 return read
tables=[];namesets=[]
for label in ['v10-wait-oct08-a','v10-wait-oct08-b','v10-indirect-oct08-b']:
 read=reader((R/'reports'/label/'guest-ram.bin').read_bytes());b=read(0x6d2b8,0x42c)
 capacity,count,ptr=struct.unpack_from('<III',b,8);assert 0<count<=capacity<10000
 entries=read(ptr,count*0x120);names=[entries[i*0x120+0x18:i*0x120+0x11c].split(b'\0')[0] for i in range(count)]
 assert all(names);folded=[x.lower() for x in names];dup=[x for x,n in collections.Counter(folded).items() if n>1]
 namesets.append(set(folded));tables.append(dict(capture=label,count=count,capacity=capacity,unique_names=len(set(folded)),duplicate_names=len(dup),names_sha256=hashlib.sha256(b'\0'.join(folded)).hexdigest()))
catalog_comparison=dict(tables=tables,previous_names_retained=len(namesets[0]&namesets[-1]),names_added=len(namesets[-1]-namesets[0]),names_removed=len(namesets[0]-namesets[-1]))
print('CATALOG',json.dumps(catalog_comparison),flush=True)
label='v10-indirect-oct08-a';ram=(R/'reports'/label/'guest-ram.bin').read_bytes();read=reader(ram)
diag=json.loads((R/'reports'/label/'gui-diagnosis.json').read_text());mods=next(s['loaded'] for s in diag['address_spaces'] if s['pd']=='0x18ab000')
fs=FAT16(R/'vm/windows2000-386-v10/windows2000-v10-2gb.img');results=[]
for name in ['WINTRUST.DLL','MSVCRT.DLL','NTDLL.DLL','KERNEL32.DLL','CRYPT32.DLL','RSAENH.DLL']:
 mod=next(m for m in mods if m['name'].upper()==name);base=mod['base'];disk=fs.content('/WINNT.1/SYSTEM32/'+name);p=pefile.PE(data=disk);p.relocate_image(base);image=p.get_memory_mapped_image()
 ignore=set()
 for imp in getattr(p,'DIRECTORY_ENTRY_IMPORT',[]):
  for s in imp.imports:ignore.update(range(s.address-base,s.address-base+4))
 count=missing=0;diff=[]
 for sec in p.sections:
  if not sec.Characteristics&0x20000000 or sec.Characteristics&0x80000000:continue
  start=sec.VirtualAddress;end=start+min(sec.Misc_VirtualSize,sec.SizeOfRawData)
  while start<end:
   n=min(end-start,4096-(start&4095))
   try:b=read(base+start,n)
   except (AssertionError,struct.error):missing+=n;start+=n;continue
   expected=image[start:start+n]
   for i,(actual,wanted) in enumerate(zip(b,expected)):
    at=start+i
    if at in ignore:continue
    count+=1
    if actual!=wanted:diff.append(dict(rva=hex(at),disk=hex(wanted),memory=hex(actual)))
   start+=n
 result=dict(module=name,base=hex(base),disk_sha256=hashlib.sha256(disk).hexdigest(),resident_code_bytes_compared=count,nonresident_bytes_skipped=missing,different_bytes=len(diff),first_differences=diff[:40]);results.append(result);print(json.dumps(result),flush=True)
fs.close()
report=dict(catalog_comparison=catalog_comparison,resident_code=results,scope='Saved user address space, non-writable executable sections; relocations applied and IAT excluded. Live snapshots non-atomic; not a full heap/shared-data corruption proof.')
(R/'reports/iteration10-indirect-integrity.json').write_text(json.dumps(report,indent=2))
