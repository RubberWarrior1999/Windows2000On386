"""Preserve exact read-only inputs and disassemble registration failure paths."""
from pathlib import Path
import sys,json,hashlib,datetime,re,collections
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'nt4-386-audit'),str(R.parent/'xp486-cpuid/tools/python')]
from inspect_installed_boot import FAT16
import pefile,capstone
O=R/'reports'/('v17-registration-errors-'+datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
O.mkdir(exist_ok=False)
fs=FAT16(R/'vm/windows2000-386-v17/windows2000-v17-2gb.img')
names=['IR41_32.AX','SERVICES.EXE','ATAPI.SYS','DISK.SYS','DSPROV.DLL','WMIPROV.DLL','WMICORE.DLL']
report={'utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'read_only':True,'live_nonatomic':True,'binaries':[],'logs':{}}
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
try:
 for path in fs.files:
  name=path.rsplit('/',1)[-1]
  if name in names and path.startswith('/WINNT.1/SYSTEM32/'):
   raw=fs.content(path);(O/name).write_bytes(raw);p=pefile.PE(data=raw)
   imports={x.address-p.OPTIONAL_HEADER.ImageBase:(i.dll.decode()+':'+(x.name.decode() if x.name else str(x.ordinal))) for i in getattr(p,'DIRECTORY_ENTRY_IMPORT',[]) for x in i.imports}
   res=[]
   for entry in getattr(getattr(p,'DIRECTORY_ENTRY_RESOURCE',None),'entries',[]):
    res.append(str(entry.name) if entry.name else entry.id)
   row={'path':path,'size':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'base':hex(p.OPTIONAL_HEADER.ImageBase),'checksum':hex(p.OPTIONAL_HEADER.CheckSum),'resource_types':res,'imports':{hex(a):v for a,v in imports.items()}}
   if name=='IR41_32.AX':
    image=p.get_memory_mapped_image();exps={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    row['exports']={k:hex(v) for k,v in exps.items()};todo=[exps['DllRegisterServer']];seen={};calls=[]
    def exe(a):return any(s.Characteristics&0x20000000 and s.VirtualAddress<=a<s.VirtualAddress+s.Misc_VirtualSize for s in p.sections)
    while todo and len(seen)<30000:
     a=todo.pop()
     while exe(a) and a not in seen:
      i=next(md.disasm(image[a:a+15],a,count=1),None)
      if i is None:break
      rowi={'rva':hex(a),'bytes':i.bytes.hex(),'asm':i.mnemonic+' '+i.op_str};seen[a]=rowi
      branch=i.group(capstone.CS_GRP_JUMP);call=i.group(capstone.CS_GRP_CALL)
      if branch or call:
       if i.operands and i.operands[0].type==capstone.x86_const.X86_OP_IMM:
        t=i.operands[0].imm
        if exe(t):todo.append(t)
       elif i.operands and i.operands[0].type==capstone.x86_const.X86_OP_MEM:
        rowi['import']=imports.get(i.operands[0].mem.disp-p.OPTIONAL_HEADER.ImageBase)
       if call:calls.append(rowi)
      if i.group(capstone.CS_GRP_RET) or i.mnemonic in ('jmp','int3','hlt'):break
      a+=i.size
    row['registration_reachable_instructions']=len(seen);row['registration_calls']=calls
    row['out_of_memory_sites']=[v for v in seen.values() if '8007000e' in v['asm']]
    row['unsupported_486_candidates']=[v for v in seen.values() if any(x in v['asm'].split() for x in ('xadd','cmpxchg','bswap','cmpxchg8b'))]
    (O/'ir41-registration-disassembly.json').write_text(json.dumps(list(seen.values()),indent=2),encoding='utf-8')
   report['binaries'].append(row)
  if path.startswith('/WINNT.1/') and path.endswith('.LOG') and any(s in path for s in ('SETUP','DEBUG','WBEM')):
   raw=fs.content(path)
   enc='utf-16le' if raw.startswith(b'\xff\xfe') or (raw and raw.count(b'\0')>len(raw)//5) else 'cp1252'
   text=raw.decode(enc,errors='replace');text=re.sub(r'(?i)\b[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}\b','[REDACTED]',text)
   text=re.sub(r'(?im)^.*(?:ProductKey|Product Key|ProductID|Product ID).*$','[REDACTED]',text)
   safe=path.strip('/').replace('/','_')+'.txt';(O/safe).write_text(text,encoding='utf-8')
   report['logs'][path]={'size':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'redacted_text':safe}
finally:fs.close()
(O/'analysis.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
print(json.dumps({'report':str(O),'ir41':[r for r in report['binaries'] if r['path'].endswith('IR41_32.AX')]} ,indent=2))
