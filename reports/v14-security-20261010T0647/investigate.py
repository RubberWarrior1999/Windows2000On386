from pathlib import Path
import sys,struct,json,hashlib,collections
R=Path(__file__).resolve().parents[2]; O=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'nt4-386-audit'),str(R.parent/'nt4-386-audit/tools/python'),str(R.parent/'xp486-cpuid/tools/python')]
from inspect_installed_boot import FAT16
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
ram=(O/'guest-ram.bin').read_bytes()
def u(b,a):return struct.unpack_from('<I',b,a)[0]
def read(v,n,pd=0x30000):
 out=b''
 while n:
  d=u(ram,pd+4*(v>>22));assert d&1 and not d&128
  t=u(ram,(d&~4095)+4*((v>>12)&1023));assert t&1 or (t&0xc01)==0x800
  k=min(n,4096-(v&4095));a=(t&~4095)+(v&4095);assert a+k<=len(ram)
  out+=ram[a:a+k];v+=k;n-=k
 return out
def uv(v,pd=0x30000):return u(read(v,4,pd),0)
def dis(b,base):return [dict(address=hex(i.address),bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str) for i in md.disasm(b,base)]
manifest=json.loads((R/'installer-v14/ntoskrnl.exe.manifest.json').read_text())
report={'read_only':True,'bugcheck':{'code':'0x1e','exception':'0xc000001d','ip':'0xfebb35e6','module':'afd.sys','base':'0xfeba1000','rva':'0x125e6'},'drivers_in_shim':sorted(set(x['module_name'] for x in manifest['items'] if x.get('domain')=='driver'))}
fs=FAT16(R/'vm/windows2000-386-v14/windows2000-v14-2gb.img')
try:
 b=fs.content('/WINNT.1/SYSTEM32/DRIVERS/AFD.SYS');(O/'afd.sys').write_bytes(b);p=pefile.PE(data=b);rva=0x125e6
 disk=p.get_data(rva,32);resident=read(0xfebb35e6,32)
 report['afd']={'sha256':hashlib.sha256(b).hexdigest(),'checksum':hex(p.OPTIONAL_HEADER.CheckSum),'size_image':hex(p.OPTIONAL_HEADER.SizeOfImage),'timestamp':hex(p.FILE_HEADER.TimeDateStamp),'disk':dis(disk,0xfebb35e6),'resident':dis(resident,0xfebb35e6),'bytes_match':disk==resident,'shim_sites':[x for x in manifest['items'] if x.get('module_name')=='afd.sys']}
 report['logs']={}
 for path in ['/WINNT.1/SETUPERR.LOG','/WINNT.1/SETUPACT.LOG','/WINNT.1/SECURITY/LOGS/SCESETUP.LOG']:
  b=fs.content(path);s=b.decode('utf-16le' if b.startswith(b'\xff\xfe') else 'cp1252',errors='replace')
  # Do not preserve license/product key text.
  s='\n'.join('[REDACTED]' if any(q in line.lower() for q in ['productkey','product key','productid','product id']) else line for line in s.splitlines())
  (O/(path.rsplit('/',1)[-1].lower()+'.txt')).write_text(s,encoding='utf-8')
  report['logs'][path]={'size':len(b),'sha256':hashlib.sha256(b).hexdigest(),'tail':s.splitlines()[-35:]}
 report['dump_files']=[dict(path=n,**e) for n,e in fs.files.items() if n.endswith('.DMP') or n.endswith('PAGEFILE.SYS')]
 report['security_modules']=[]
 for name in ['syssetup.dll','scecli.dll','scesrv.dll','services.exe','lsass.exe','lsasrv.dll','advapi32.dll','esent.dll','rpcrt4.dll']:
  path='/WINNT.1/SYSTEM32/'+name.upper();b=fs.content(path);p=pefile.PE(data=b)
  symbols=[e.name.decode(errors='replace') for e in getattr(p,'DIRECTORY_ENTRY_EXPORT',object()).symbols if e.name] if hasattr(p,'DIRECTORY_ENTRY_EXPORT') else []
  imports={i.dll.decode():[x.name.decode(errors='replace') if x.name else '#'+str(x.ordinal) for x in i.imports] for i in getattr(p,'DIRECTORY_ENTRY_IMPORT',[])}
  ops=[]
  for sec in p.sections:
   if sec.Characteristics&0x20000000:
    md.skipdata=True
    for i in md.disasm(sec.get_data(),sec.VirtualAddress):
     if i.mnemonic.removeprefix('lock ') in ['xadd','cmpxchg','bswap','cmpxchg8b']:
      ops.append({'rva':hex(i.address),'bytes':i.bytes.hex(),'asm':i.mnemonic+' '+i.op_str})
  report['security_modules'].append({'name':name,'sha256':hashlib.sha256(b).hexdigest(),'preferred_base':hex(p.OPTIONAL_HEADER.ImageBase),'exports':[x for x in symbols if any(k.lower() in x.lower() for k in ['sce','security','service','template'])],'imports':imports,'instructions':ops,'shim_sites':sum(x.get('module_name')==name for x in manifest['items'])})
finally:fs.close()
# Actual loaded kernel modules and process directories, from saved RAM only.
modules=[];head=0x804815c0;at=uv(head);seen=set()
while at!=head and at not in seen and len(seen)<512:
 seen.add(at)
 try:
  length=int.from_bytes(read(at+0x2c,2),'little');name=read(uv(at+0x30),length).decode('utf-16le');base=uv(at+0x18);size=uv(at+0x20)
  modules.append({'name':name,'base':hex(base),'size':hex(size),'checksum':hex(uv(at+0x40))})
  at=uv(at)
 except Exception as e:report['module_walk_error']=str(e);break
report['loaded_modules']=modules
(O/'analysis.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
print(json.dumps({k:report[k] for k in ['bugcheck','drivers_in_shim','afd','logs','dump_files']},indent=2))
