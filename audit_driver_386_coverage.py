"""Read-only guest/media inventory; never modifies a VM or patch catalog.

Keep unresolved instruction candidates. Recursive reachability is supporting
evidence, not a reason to drop real sites reached through indirect calls.
"""
from pathlib import Path
import sys,struct,json,hashlib,collections,datetime,subprocess,io,re
from types import SimpleNamespace
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'nt4-386-audit'),str(R.parent/'nt4-386-audit/tools/python'),str(R.parent/'xp486-cpuid/tools/python')]
from inspect_installed_boot import FAT16
import pefile,capstone,pycdlib
from capstone.x86_const import X86_OP_IMM,X86_GRP_MMX,X86_GRP_SSE1,X86_GRP_SSE2,X86_GRP_SSE3,X86_GRP_SSSE3,X86_GRP_SSE41,X86_GRP_SSE42
import build_kernel_386 as builder
builder.ITERATION=14
label=sys.argv[1] if len(sys.argv)>1 else 'driver-audit-'+datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
reuse='--reuse-extracted' in sys.argv
O=R/'reports'/label;O.mkdir(exist_ok=reuse);(O/'binaries').mkdir(exist_ok=reuse);(O/'cabinets').mkdir(exist_ok=reuse)
manifest=json.loads((R/'installer-v14/ntoskrnl.exe.manifest.json').read_text())
loaded=json.loads((R/'reports/v14-security-20261010T0647/analysis.json').read_text())['loaded_modules']
loaded_names={x['name'].lower() for x in loaded}
covered=collections.defaultdict(list)
for x in manifest['items']:
 if x.get('domain') in ['driver','user']:covered[(x['module_name'].lower(),x['rva'],x['bytes'])].append(x)
allmods={};source_errors=[];excluded=[];sources=[]
def digest(b):return hashlib.sha256(b).hexdigest()
def add(raw,source,name,force=False):
 try:
  if not raw.startswith(b'MZ'):return
  p=pefile.PE(data=raw,fast_load=True)
  if p.FILE_HEADER.Machine!=0x14c or p.OPTIONAL_HEADER.Magic!=0x10b:
   excluded.append({'source':source,'reason':'Not x86 PE32'});return
  if name.lower().startswith(('ntoskrnl','ntkrnl')):
   excluded.append({'source':source,'reason':'Kernel/shim already audited separately; not a driver'});return
  native=p.OPTIONAL_HEADER.Subsystem==1
  if not (force or native or name.lower().endswith(('.sys','.drv'))):return
  sha=digest(raw);key=(name.lower(),sha)
  if key in allmods:allmods[key]['sources'].append(source);return
  dest=O/'binaries'/(sha[:16]+'-'+name.lower())
  if dest.exists():assert dest.read_bytes()==raw
  else:dest.write_bytes(raw)
  allmods[key]={'name':name.lower(),'sha256':sha,'sources':[source],'binary':str(dest),'native_subsystem':native}
 except Exception as e:source_errors.append({'source':source,'error':str(e)})
disk=R/'vm/windows2000-386-v14/windows2000-v14-2gb.img';f=FAT16(disk)
try:
 for path,e in f.files.items():
  if not path.startswith('/WINNT.1/'):continue
  name=path.rsplit('/',1)[-1]
  if path.endswith(('.SYS','.DRV','.DLL','.EXE')):
   # Native PE modules outside System32/Drivers include video drivers and HAL.
   add(f.content(path),'installed:'+path,name,force='/SYSTEM32/DRIVERS/' in path)
 for path,e in f.files.items():
  if path.startswith('/WINNT.1/') and path.endswith(('/DRIVER.CAB','/SP4.CAB')):
   raw=f.content(path);cab=O/'cabinets'/path.rsplit('/',1)[-1].lower()
   if cab.exists():assert cab.read_bytes()==raw
   else:cab.write_bytes(raw)
   dest=O/'cabinets'/cab.stem;dest.mkdir(exist_ok=reuse)
   for pattern in ['*.sys','*.dll','*.drv']:
    cp=subprocess.CompletedProcess([],0,b'',b'') if reuse else subprocess.run(['expand.exe','-F:'+pattern,str(cab),str(dest)],capture_output=True)
    sources.append({'source':'installed:'+path,'pattern':pattern,'cab_sha256':digest(raw),'returncode':cp.returncode})
    if cp.returncode:source_errors.append({'source':path,'pattern':pattern,'expand_exit':cp.returncode,'output':cp.stdout.decode(errors='replace')[-500:]})
   for q in dest.iterdir():
    if q.is_file():add(q.read_bytes(),'cache:'+path+'!'+q.name,q.name,force=q.suffix.lower() in ['.sys','.drv'])
finally:f.close()
print('Installed and driver cache unique images',len(allmods),flush=True)
# Cover directly compressed CD drivers and UNIPROC variants as future sources.
iso=R.parent/'Windows 2000 - 386 installer v14 experimental.iso'
c=pycdlib.PyCdlib();c.open(str(iso));media=O/'media';media.mkdir(exist_ok=reuse)
try:
 for directory,dirs,files in c.walk(iso_path='/I386'):
  for filename in files:
   name=filename.split(';')[0].lower()
   if not name.endswith(('.sy_','.sys','.dr_','.drv','.dl_','.dll')):continue
   expanded=name[:-1]+{'.sy_':'s','.dr_':'v','.dl_':'l'}[Path(name).suffix] if name.endswith(('.sy_','.dr_','.dl_')) else name
   path=directory.rstrip('/')+'/'+filename;fp=io.BytesIO();c.get_file_from_iso_fp(fp,iso_path=path);raw=fp.getvalue()
   if raw.startswith(b'MSCF'):
    folder=media/digest(path.encode())[:12];folder.mkdir(exist_ok=True);cab=folder/name;q=folder/expanded
    if cab.exists():assert cab.read_bytes()==raw
    else:cab.write_bytes(raw)
    cp=subprocess.CompletedProcess([],0,b'',b'') if reuse and q.exists() else subprocess.run(['expand.exe','-r',str(cab),str(folder)],capture_output=True)
    if cp.returncode or not q.exists():
     source_errors.append({'source':'iso:'+path,'error':'expand failed','exit':cp.returncode});continue
    raw=q.read_bytes()
   elif raw.startswith(b'SZDD'):
    folder=media/digest(path.encode())[:12];folder.mkdir(exist_ok=True);compressed=folder/name;compressed.write_bytes(raw);q=folder/expanded
    cp=subprocess.run(['expand.exe',str(compressed),str(q)],capture_output=True)
    if cp.returncode or not q.exists():
     source_errors.append({'source':'iso:'+path,'error':'Legacy SZDD expand failed','exit':cp.returncode});continue
    raw=q.read_bytes()
   elif not raw.startswith(b'MZ'):
    source_errors.append({'source':'iso:'+path,'error':'Unrecognized source compression','signature':raw[:16].hex()});continue
   add(raw,'iso:'+path,expanded,force=expanded.endswith(('.sys','.drv')))
finally:c.close()
print('Including CD unique images',len(allmods),flush=True)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True;md.skipdata=True
one=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);one.detail=True
ops={'xadd','cmpxchg','bswap','cmpxchg8b','invlpg','invd','wbinvd','cpuid','rdmsr','wrmsr','rdtsc','rdpmc','sysenter','sysexit','fcomi','fcomip','fucomi','fucomip','ud2'}
groups={X86_GRP_MMX,X86_GRP_SSE1,X86_GRP_SSE2,X86_GRP_SSE3,X86_GRP_SSSE3,X86_GRP_SSE41,X86_GRP_SSE42}
def opname(i):return i.mnemonic.removeprefix('lock ').removeprefix('rep ')
def interesting(i):
 op=opname(i)
 return op in ops or op.startswith('cmov') or (op=='mov' and 'cr4' in i.op_str) or (i.id and any(g in groups for g in i.groups))
def reach(p,sections):
 def exe(a):return any(s.VirtualAddress<=a<s.VirtualAddress+min(s.Misc_VirtualSize,s.SizeOfRawData) for s in sections)
 base=p.OPTIONAL_HEADER.ImageBase;roots={p.OPTIONAL_HEADER.AddressOfEntryPoint}
 roots.update(e.address for e in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if not e.forwarder)
 # Driver dispatch/vtables commonly use relocated function pointers.
 for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]):
  for e in block.entries:
   if e.type!=3:continue
   try:v=struct.unpack('<I',p.get_data(e.rva,4))[0]-base
   except struct.error:continue
   if exe(v) and p.get_data(v,3).startswith((b'\x55\x8b\xec',b'\x8b\xff',b'\x53',b'\x56',b'\x57',b'\x83\xec',b'\x81\xec',b'\x8b\x4c\x24',b'\x8b\x44\x24')):roots.add(v)
 # Decode each aligned instruction once with the lightweight API; use a
 # one-instruction decode for branch targets absent from the linear map.
 lite=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);lite.skipdata=True;cache={}
 for sec in sections:
  for address,size,op,operands in lite.disasm_lite(sec.get_data(),sec.VirtualAddress):cache[address]=(size,op,operands)
 todo=[v for v in roots if exe(v)];seen=set();indirect=set()
 while todo:
  a=todo.pop()
  while exe(a) and a not in seen:
   decoded=cache.get(a)
   if decoded is None:
    decoded=next(lite.disasm_lite(p.get_data(a,15),a,count=1),None)
    if decoded is None:break
    decoded=decoded[1:];cache[a]=decoded
   size,op,operands=decoded
   if op=='.byte':break
   seen.add(a);n=a+size
   if op.startswith(('j','call','loop')):
    if re.fullmatch(r'0x[0-9a-fA-F]+',operands):
     target=int(operands,16)
     if exe(target):todo.append(target)
    else:indirect.add(a)
   if op.startswith(('ret','iret')) or op in ['int3','hlt','ud2','jmp']:break
   a=n
 return roots,seen,indirect
records=[];faults={('afd.sys',0x125e6)}
for idx,mod in enumerate(allmods.values()):
 try:
  raw=Path(mod['binary']).read_bytes();p=pefile.PE(data=raw);secs=[s for s in p.sections if s.Characteristics&0x20000000]
  supported,rejected=builder.collect(p,True);accepted={x['rva']:x for x in supported};bad={x['rva']:x for x in rejected}
  roots,reached,indirect=reach(p,secs);candidates={};linear=set()
  for sec in secs:
   b=sec.get_data()
   for i in md.disasm(b,sec.VirtualAddress):
    linear.add(i.address)
    if i.id and interesting(i):candidates[i.address]=i
   # Independent opcode search prevents linear decoding/alignment misses.
   for m in re.finditer(b'\x0f[\xb0\xb1\xc0\xc1\xc7\xc8-\xcf\x08\x09\x01\x20\x22\xa2\x30-\x35\x40-\x4f]',b):
    q=m.start();start=q
    while start and q-start<4 and b[start-1] in [0xf0,0x66,0x67,0x26,0x2e,0x36,0x3e,0x64,0x65]:start-=1
    a=sec.VirtualAddress+start
    ins=list(one.disasm(b[start:start+15],a,count=1))
    if ins and interesting(ins[0]):candidates.setdefault(a,ins[0])
  sites=[]
  for a,i in sorted(candidates.items()):
   op=opname(i);bs=i.bytes.hex();match=covered.get((mod['name'],a,bs),[])
   valid=[x for x in match if x['module']['checksum']==p.OPTIONAL_HEADER.CheckSum and x['module']['image_size']==p.OPTIONAL_HEADER.SizeOfImage]
   identity=any(x['module']['sha256']==mod['sha256'] for x in valid)
   directories=[j for j,d in enumerate(p.OPTIONAL_HEADER.DATA_DIRECTORY) if j!=4 and d.VirtualAddress and d.VirtualAddress<=a<d.VirtualAddress+d.Size]
   evidence='observed-runtime-fault' if (mod['name'],a) in faults and mod['sha256']=='5c43ba799e6e07d46a195241bdd27d0b35290b0d493047632fa3207e9b566560' else 'control-flow-reached' if a in reached else 'linear-candidate' if a in linear else 'opcode-candidate'
   if a not in accepted and a not in bad and op in ['xadd','cmpxchg','bswap','invlpg','cmpxchg8b'] and not directories:
    # Operand support is independent of the linear sweep's chosen alignment.
    view=SimpleNamespace(sections=[SimpleNamespace(Characteristics=0x20000000,VirtualAddress=a,get_data=lambda b=bytes(i.bytes):b)],OPTIONAL_HEADER=SimpleNamespace(DATA_DIRECTORY=[]))
    form,unsupported=builder.collect(view,True)
    if form:accepted[a]=form[0]
    elif unsupported:bad[a]=unsupported[0]
   status='covered-exact-image' if identity else 'guard-matches-different-image' if valid else 'not-covered'
   sites.append({'rva':a,'rva_hex':hex(a),'bytes':bs,'asm':i.mnemonic+' '+i.op_str,'op':op,'evidence':evidence,'data_directory_overlap':directories,'v14_coverage':status,'current_emulator_form':a in accepted,'unsupported_form':a in bad,'entry':accepted.get(a),'note':'May be CPU-detection/gated, deliberate trap, data, or unsupported hardware branch; not every occurrence is an unconditional failure.'})
  mod.update({'image_size':p.OPTIONAL_HEADER.SizeOfImage,'checksum':p.OPTIONAL_HEADER.CheckSum,'preferred_base':p.OPTIONAL_HEADER.ImageBase,'loaded_at_last_bsod':mod['name'] in loaded_names,'installed':any(s.startswith('installed:') for s in mod['sources']),'sections':len(secs),'reachable_roots':len(roots),'decoded_reachable':len(reached),'unresolved_indirect_branches':len(indirect),'sites':sites,'counts':dict(collections.Counter(x['op'] for x in sites)),'uncovered_supported_reached':sum(x['v14_coverage']=='not-covered' and x['current_emulator_form'] and x['evidence'] in ['control-flow-reached','observed-runtime-fault'] and not x['data_directory_overlap'] for x in sites)})
  records.append(mod)
 except Exception as e:source_errors.append({'source':mod['sources'],'error':'audit: '+str(e)})
 if idx%25==0:print('Audited',idx+1,'/',len(allmods),flush=True)
summary={'utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'read_only_guest':True,'guest_disk':str(disk),'media':str(iso),'unique_images':len(records),'installed_unique_images':sum(m['installed'] for m in records),'images_with_candidates':sum(bool(m['sites']) for m in records),'sites':sum(len(m['sites']) for m in records),'op_counts':dict(collections.Counter(s['op'] for m in records for s in m['sites'])),'coverage_counts':dict(collections.Counter(s['v14_coverage'] for m in records for s in m['sites'])),'evidence_counts':dict(collections.Counter(s['evidence'] for m in records for s in m['sites'])),'uncovered_supported_reached':sum(m['uncovered_supported_reached'] for m in records),'source_errors':source_errors,'excluded':excluded,'sources':sources,'limits':['Static inventory cannot prove every indirect or generated code path.','Unresolved sites are retained; they are not silently excluded.','Variants from driver cache and CD are separate exact images, not added installed failures.','CPU feature checks, privilege context, MMIO and operand-page boundaries require separate validation.','No changes to VM, ISO, kernel, active catalogs or automation.']}
(O/'inventory.json').write_text(json.dumps({'summary':summary,'modules':records},indent=2),encoding='utf-8')
(O/'summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
print(json.dumps(summary,indent=2),flush=True)
