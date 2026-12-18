"""Read-only inspection of source ISO; writes extracted inputs/reports locally."""
from pathlib import Path
import sys, io, json, hashlib, subprocess, re
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent/'xp486-cpuid/tools/python'))
import pycdlib, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ISO = ROOT.parent/'Windows 2000 (SP4).iso'
SRC = ROOT/'source'; SRC.mkdir(exist_ok=True)
EXP = ROOT/'expanded'; EXP.mkdir(exist_ok=True)
REPORT = ROOT/'reports'; REPORT.mkdir(exist_ok=True)
names = {'setupldr.bin','ntldr','ntdetect.com','txtsetup.sif','dosnet.inf',
 'ntoskrnl.ex_','ntkrnlmp.ex_','ntkrnlpa.ex_','ntkrpamp.ex_','hal.dl_',
 'halacpi.dl_','halmps.dl_','setupdd.sy_','ntdll.dl_','kernel32.dl_',
 'win32k.sy_','ntfs.sy_','fastfat.sy_','tcpip.sy_','atapi.sy_',
 'scsiport.sy_','vga.dl_','videoprt.sy_','csrsrv.dl_','smss.ex_','winlogon.ex_',
 'advapi32.dl_','shlwapi.dl_','msxml.dl_','ntdll.dll','win32k.sy_'}
c=pycdlib.PyCdlib(); c.open(str(ISO))
manifest={'iso':str(ISO),'size':ISO.stat().st_size,
 'sha256':hashlib.file_digest(ISO.open('rb'),'sha256').hexdigest(),
 'eltorito':bool(c.eltorito_boot_catalog),'joliet':c.has_joliet(),
 'selected_inputs':[],'root_files':[]}
manifest['root_files']=next(c.walk(iso_path='/'))[2]
for directory, dirs, files in c.walk(iso_path='/I386'):
 for name in files:
  clean=name.split(';')[0].lower()
  if clean not in names or directory not in ('/I386','/I386/SYSTEM32','/I386/UNIPROC'): continue
  prefix = directory.removeprefix('/I386').strip('/').lower()
  local_src=SRC/prefix; local_src.mkdir(exist_ok=True)
  local_exp=EXP/prefix; local_exp.mkdir(exist_ok=True)
  dest=local_src/clean; path=directory+'/'+name
  c.get_file_from_iso(local_path=str(dest),iso_path=path)
  d=dest.read_bytes()
  record={'path':path,'bytes':len(d),'sha256':hashlib.sha256(d).hexdigest()}
  if d[:4] in (b'MSCF',b'SZDD'):
   r=subprocess.run(['expand.exe','-r',str(dest),str(local_exp)],capture_output=True)
   record['expand_returncode']=r.returncode
   if r.returncode: raise RuntimeError(str(record)+repr(r.stdout+r.stderr))
  else: (local_exp/clean).write_bytes(d)
  manifest['selected_inputs'].append(record)
c.close()
(REPORT/'source-manifest.json').write_text(json.dumps(manifest,indent=2),encoding='utf-8')
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
targets={'cmpxchg','cmpxchg8b','xadd','bswap','invlpg','invd','wbinvd','cpuid',
 'rdtsc','rdmsr','wrmsr','sysenter','sysexit','fxsave','fxrstor','ud2'}
cache_path=REPORT/'core-inventory.json'
cache={i['file']:i for i in json.loads(cache_path.read_text())['images']} if cache_path.exists() else {}
items=[]; loader_strings=[]
for file in sorted(EXP.rglob('*')):
 if not file.is_file(): continue
 d=file.read_bytes()
 relative=file.relative_to(EXP).as_posix()
 if file.name in ('setupldr.bin','ntldr','ntdetect.com'):
  for m in re.finditer(rb'[ -~]{8,}',d):
   if any(w in m.group().lower() for w in (b'processor',b'486',b'386',b'pentium',b'cpu')):
    loader_strings.append({'file':file.name,'offset':hex(m.start()),'text':m.group().decode('ascii')})
 if relative in cache and cache[relative]['sha256']==hashlib.sha256(d).hexdigest():
  items.append(cache[relative]); continue
 try: p=pefile.PE(data=d)
 except pefile.PEFormatError: continue
 if p.FILE_HEADER.Machine!=0x14c: continue
 item={'file':relative,'sha256':hashlib.sha256(d).hexdigest(),
  'image_base':hex(p.OPTIONAL_HEADER.ImageBase),'entry':hex(p.OPTIONAL_HEADER.AddressOfEntryPoint),
  'image_size':p.OPTIONAL_HEADER.SizeOfImage,'checksum_valid':p.verify_checksum(),
  'sections':[{'name':s.Name.rstrip(b'\0').decode(),'rva':hex(s.VirtualAddress),
   'raw':hex(s.PointerToRawData),'virtual_size':s.Misc_VirtualSize,
   'raw_size':s.SizeOfRawData,'flags':hex(s.Characteristics)} for s in p.sections],
  'hits':{},'exports':{}}
 if hasattr(p,'VS_FIXEDFILEINFO'):
  v=p.VS_FIXEDFILEINFO[0]
  item['version']='.'.join(str(n) for n in (v.FileVersionMS>>16,v.FileVersionMS&65535,v.FileVersionLS>>16,v.FileVersionLS&65535))
 for e in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]):
  if e.name and any(w in e.name.lower() for w in (b'interlocked',b'flush',b'processor',b'probe',b'accessfault')):
   item['exports'][e.name.decode()]=hex(e.address)
 listing=[]
 for sec in p.sections:
  if not sec.Characteristics&0x20000000: continue
  for a,size,m,o in md.disasm_lite(sec.get_data(),sec.VirtualAddress):
   op=m.removeprefix('lock ')
   if op in targets or op.startswith('cmov') or (op=='mov' and ('cr0' in o or 'cr4' in o)):
    item['hits'].setdefault(op,[]).append({'rva':hex(a),'offset':hex(p.get_offset_from_rva(a)),
      'instruction':m+' '+o,'bytes':d[p.get_offset_from_rva(a):p.get_offset_from_rva(a)+size].hex()})
   if file.name in ('ntoskrnl.exe','hal.dll','setupdd.sys','ntdll.dll'):
    listing.append(f'{a:08x} {m:14} {o}')
 if listing: (REPORT/(relative.replace('/','-')+'.asm.txt')).write_text('\n'.join(listing),encoding='utf-8')
 items.append(item); p.close()
(REPORT/'core-inventory.json').write_text(json.dumps({'method':'32-bit linear disassembly of executable PE sections; candidates only, no reachability proof; raw/mixed-mode loaders excluded from PE count','images':items,'loader_strings':loader_strings},indent=2),encoding='utf-8')
print('ISO',manifest['sha256'],'El Torito',manifest['eltorito'],'selected files',len(manifest['selected_inputs']))
for i in items: print(i['file'],i.get('version',''),{k:len(v) for k,v in i['hits'].items()})
print('Loader strings',loader_strings)
