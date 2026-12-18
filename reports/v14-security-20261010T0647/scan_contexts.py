from pathlib import Path
import sys,struct,json,collections
R=Path(__file__).resolve().parents[2];O=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'nt4-386-audit/tools/python'),str(R.parent/'xp486-cpuid/tools/python')]
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
p=pefile.PE(str(R/'installer-v14/ntoskrnl.exe'));ex={x.name.decode():x.address+0x80400000 for x in p.DIRECTORY_ENTRY_EXPORT.symbols if x.name}
results=[]
for label in ['v14-user-check-20261010T0339','v14-user-check-20261010T0455','v14-security-20261010T0647']:
 ram=(R/'reports'/label/'guest-ram.bin').read_bytes()
 def u(a):return struct.unpack_from('<I',ram,a)[0]
 def rd(v,n,pd=0x30000):
  out=b''
  while n:
   d=u(pd+4*(v>>22));assert d&1 and not d&128
   t=u((d&~4095)+4*((v>>12)&1023));assert t&1 or (t&0xc01)==0x800
   k=min(n,4096-(v&4095));a=(t&~4095)+(v&4095);assert a+k<=len(ram)
   out+=ram[a:a+k];v+=k;n-=k
  return out
 def uv(v,pd=0x30000):return int.from_bytes(rd(v,4,pd),'little')
 procs=[];ep=uv(ex['PsInitialSystemProcess']);head=ep+0xa0;at=head;seen=set()
 while at not in seen:
  seen.add(at);ep=at-0xa0
  if rd(ep,1)!=b'\x03':break
  name=rd(ep+0x1fc,16).split(b'\0')[0].decode();pd=uv(ep+0x18);row={'name':name,'pd':hex(pd),'modules':[],'threads':[]}
  if name in ['services.exe','lsass.exe','setup.exe','winlogon.exe']:
   thhead=ep+0x50;t=uv(thhead);ts=set();pebs=set()
   while t!=thhead and t not in ts and len(ts)<150:
    ts.add(t);th=t-0x1a4
    if rd(th,1)!=b'\x06' or uv(th+0x44)!=ep:break
    try:
     teb=uv(th+0x20);assert uv(teb+0x18,pd)==teb;peb=uv(teb+0x30,pd);pebs.add(peb)
     stackbase=uv(teb+4,pd);limit=uv(teb+8,pd)
     row['threads'].append({'thread':hex(th),'teb':hex(teb),'stack_base':hex(stackbase),'stack_limit':hex(limit)})
    except (AssertionError,struct.error):pass
    t=uv(t)
   for peb in pebs:
    try:
     ldr=uv(peb+12,pd);h=ldr+12;m=uv(h,pd);ms=set()
     while m!=h and m not in ms and len(ms)<150:
      ms.add(m);ln=int.from_bytes(rd(m+0x2c,2,pd),'little');assert ln<1024
      nm=rd(uv(m+0x30,pd),ln,pd).decode('utf-16le');row['modules'].append({'name':nm,'base':uv(m+0x18,pd),'size':uv(m+0x20,pd)});m=uv(m,pd)
    except (AssertionError,struct.error):pass
  procs.append(row);at=uv(at)
 records=[]
 for code in [0xc000001d,0xc000001e,0xc0000005,0xc0000096,0xc00000fd,0xc0000094,0xe06d7363]:
  needle=struct.pack('<I',code);a=0
  while True:
   a=ram.find(needle,a)
   if a<0:break
   if a+80<=len(ram):
    v=struct.unpack_from('<20I',ram,a)
    if v[1]<=3 and v[4]<=15 and 0x10000<=v[3]<0xffff0000:
     owners=[]
     for pr in procs:
      for m in pr['modules']:
       if m['base']<=v[3]<m['base']+m['size']:
        owner={'process':pr['name'],'module':m['name'],'rva':hex(v[3]-m['base'])}
        try:owner['code']=[i.mnemonic+' '+i.op_str for i in md.disasm(rd(v[3],16,int(pr['pd'],16)),v[3])]
        except (AssertionError,struct.error):pass
        owners.append(owner)
     records.append({'physical':hex(a),'exception':hex(code),'ip':hex(v[3]),'flags':v[1],'nested':hex(v[2]),'parameters':[hex(x) for x in v[5:5+v[4]]],'possible_owners':owners})
   a+=1
 result={'capture':label,'processes':procs,'candidate_records_only':records};results.append(result)
 print(label,'records',len(records),'owned',json.dumps([x for x in records if x['possible_owners']]))
 print('services modules',[(m['name'],hex(m['base'])) for pr in procs if pr['name']=='services.exe' for m in pr['modules']])
(O/'exception-context-search.json').write_text(json.dumps(results,indent=2),encoding='utf-8')
