"""W2K SP4 exact-image #UD compatibility shim, first executable iteration.

Own trap sites are derived from W2K, not copied from NT4. PIC code is retained
before relocations so SETUPLDR's relocation trimming cannot discard the shim.
One genuine family-3 CPU; exact 32-bit kernel XADD/CMPXCHG/BSWAP and INVLPG.
Unknown instructions retain the original #UD handler. Paging uses native #PF.
"""
from pathlib import Path
import sys,struct,hashlib,json,collections
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'nt4-386-audit/tools/python'),str(R.parent/'xp486-cpuid/tools/python')]
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86_const import X86_OP_REG,X86_OP_MEM
from keystone import Ks,KS_ARCH_X86,KS_MODE_32
ITERATION=int(next((x.split('=')[1] for x in sys.argv if x.startswith('--iteration=')),'3'))
OUT=R/f'installer-v{ITERATION}'
REG={'eax':0x44,'ecx':0x40,'edx':0x3c,'ebx':0x5c,'ebp':0x60,'esi':0x58,'edi':0x54}
FLAGMASK=0x8d5
CONFIG={
 'ntkrnlmp.exe':dict(sha='0475b4d13494a377af1cbcc6b3a9f20074460424a97c260766b1c8e1effc2c81',hook=0x69d09,original='f6456c017457',fallback=0x69d66,fallthrough=0x69d0f,ret=0x68a70,pf=0x6b05c,gate=0x15742e),
 'ntoskrnl.exe':dict(sha='84172dbd7e148dcf6e87c2e75e0c8716b3afcb6041b39802f63fd7fb67d7a152',hook=0x6695a,original='f6456c017453',fallback=0x669b3,fallthrough=0x66960,ret=0x656dc,pf=0x67ca8,gate=0x1523a1)}
def align(x,a):return (x+a-1)//a*a
def collect(p,include_cx8=False):
 md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;md.skipdata=True;items=[];rejected=[]
 for sec in p.sections:
  if not sec.Characteristics&0x20000000:continue
  for i in md.disasm(sec.get_data(),sec.VirtualAddress):
   if ITERATION>=14 and any(d.VirtualAddress and d.Size and d.VirtualAddress<=i.address<d.VirtualAddress+d.Size for j,d in enumerate(p.OPTIONAL_HEADER.DATA_DIRECTORY) if j!=4):continue
   op=i.mnemonic.removeprefix('lock ')
   if op not in ['xadd','cmpxchg','bswap','invlpg']+(['cmpxchg8b'] if include_cx8 else []):continue
   x=dict(rva=i.address,size=i.size,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str,op=op)
   try:
    if op=='invlpg':assert len(i.operands)==1 and i.operands[0].type==X86_OP_MEM
    elif op=='cmpxchg8b':
     assert len(i.operands)==1 and i.operands[0].type==X86_OP_MEM and i.operands[0].size==8
     assert not any(t in i.prefix for t in [0x66,0x67,0xf2,0xf3])
     dst=i.operands[0];assert not dst.mem.segment
     x['memory']=dict(base=i.reg_name(dst.mem.base) if dst.mem.base else '',index=i.reg_name(dst.mem.index) if dst.mem.index else '',scale=dst.mem.scale,displacement=dst.mem.disp)
     assert all(not n or n in REG or n=='esp' for n in [x['memory']['base'],x['memory']['index']])
    else:
     assert not any(t in i.prefix for t in [0x66,0x67,0xf2,0xf3])
     assert all(t.size==4 for t in i.operands)
     if op=='bswap':
      assert len(i.operands)==1 and i.operands[0].type==X86_OP_REG
      x['dest_register']=i.reg_name(i.operands[0].reg);assert x['dest_register'] in REG
     else:
      assert len(i.operands)==2 and i.operands[1].type==X86_OP_REG
      x['source_register']=i.reg_name(i.operands[1].reg);assert x['source_register'] in REG
      dst=i.operands[0]
      if dst.type==X86_OP_REG:
       x['dest_register']=i.reg_name(dst.reg);assert x['dest_register'] in REG
      else:
       assert dst.type==X86_OP_MEM and not dst.mem.segment
       x['memory']=dict(base=i.reg_name(dst.mem.base) if dst.mem.base else '',index=i.reg_name(dst.mem.index) if dst.mem.index else '',scale=dst.mem.scale,displacement=dst.mem.disp)
       assert all(not n or n in REG or n=='esp' for n in [x['memory']['base'],x['memory']['index']])
   except (AssertionError,AttributeError):rejected.append(x);continue
   items.append(x)
 return items,rejected

def assembly(p,rva,items,cfg,stats):
 ex={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
 # Record UD before any operand dereference; useful even on native fallbacks.
 a=[f'cli; call anchor; anchor: pop ebx; sub ebx,{rva+6}',
    f'inc dword ptr [ebx+{stats}]; mov eax,[ebp+0x68]; mov [ebx+{stats+4}],eax',
    'cmp byte ptr fs:[0x138],3; jne original',
    f'cmp byte ptr [ebx+{ex["KeNumberProcessors"]}],1; ja original',
    'cmp word ptr [ebp+0x6c],8; je kernel_dispatch',
    'cmp word ptr [ebp+0x6c],0x1b; jne original; jmp user_dispatch',
    'kernel_dispatch: sub eax,ebx']
 def tree(entries,label,miss):
  a.append(label+':')
  if not entries:a.append('jmp '+miss);return
  middle=len(entries)//2;key,k=entries[middle]
  a.extend([f'cmp eax,{key}; je h{k}',f'jb {label+"l" if middle else miss}',f'jmp {label+"r" if middle+1<len(entries) else miss}'])
  if middle:tree(entries[:middle],label+'l',miss)
  if middle+1<len(entries):tree(entries[middle+1:],label+'r',miss)
 if ITERATION>=6:
  tree(sorted((x['rva'],k) for k,x in enumerate(items) if x.get('domain','kernel')=='kernel'),'kernel_tree','driver_dispatch')
  a.append('driver_dispatch:')
 else:
  for k,x in enumerate(items):
   if x.get('domain','kernel')=='kernel':a.append(f'cmp eax,{x["rva"]}; je h{k}')
 driver_groups=collections.defaultdict(list)
 for k,x in enumerate(items):
  if x.get('domain')=='driver':
   driver_groups[(x['module_name'],x['module']['checksum'],x['module']['image_size'],x['rva'])].append(k)
 drivers={(x['module_name'],x['module']['checksum'],x['module']['image_size']):x['module'] for x in items if x.get('domain')=='driver'}
 if drivers:
  head=0x85bc0 if cfg['hook']==0x69d09 else 0x815c0
  if ITERATION>=19:
   # KeLoaderBlock survives into GUI setup but only describes boot modules.
   # Prefer the initialized PsLoadedModuleList for late-loaded drivers.
   a.extend([f'lea esi,[ebx+{head}]; mov edi,[esi]',
    'test edi,edi; jz boot_module_list; cmp edi,esi; je boot_module_list',
    'cmp edi,0x80000000; jb boot_module_list',
    'cmp dword ptr [edi+4],esi; je list_ready',
    f'boot_module_list: mov esi,[ebx+{ex["KeLoaderBlock"]}]; test esi,esi; jz original',
    'list_ready: mov edi,[esi]; mov ecx,512'])
  else:
   a.extend([f'mov esi,[ebx+{ex["KeLoaderBlock"]}]; test esi,esi; jnz list_ready',f'lea esi,[ebx+{head}]',
    'list_ready: mov edi,[esi]; mov ecx,512'])
  a.extend([
   'module_loop: cmp edi,esi; je '+('module_list_end' if ITERATION>=19 else 'original')+'; test ecx,ecx; jz original; dec ecx',
   'mov eax,[ebp+0x68]; sub eax,[edi+0x18]; cmp eax,[edi+0x20]; jb module_found; mov edi,[edi]; jmp module_loop',
   'module_found: mov esi,[edi+0x30]'])
  for n,((name,checksum,image_size),mod) in enumerate(drivers.items()):
   if ITERATION<27:
    # Preserve historical code generation for the documented older images.
    a.extend([f'cmp word ptr [edi+0x2c],{len(name)*2}; jne module_next{n}',f'cmp dword ptr [edi+0x40],{mod["checksum"]}; jne module_next{n}',
     f'cmp dword ptr [edi+0x20],{mod["image_size"]}; je module_size{n}; cmp dword ptr [edi+0x20],{align(mod["image_size"],4096)}; jne module_next{n}; module_size{n}:'])
   else:
    a.append(f'cmp word ptr [edi+0x2c],{len(name)*2}; jne module_next{n}')
    accepted=[dict(checksum=checksum,image_size=image_size)]+mod.get('compatible_images',[])
    for v,identity in enumerate(accepted):
     miss=f'module_identity{n}_{v+1}' if v+1<len(accepted) else f'module_next{n}'
     a.extend([f'cmp dword ptr [edi+0x40],{identity["checksum"]}; jne {miss}',
      f'cmp dword ptr [edi+0x20],{identity["image_size"]}; je module_size{n}',
      f'cmp dword ptr [edi+0x20],{align(identity["image_size"],4096)}; je module_size{n}',f'jmp {miss}'])
     if v+1<len(accepted):a.append(miss+':')
    a.append(f'module_size{n}:')
   b=name.lower().encode('utf-16le')
   for off in range(0,len(b),4):
    part=b[off:off+4];reg='edx' if len(part)==4 else 'dx';typ='dword' if len(part)==4 else 'word';mask=0x00200020 if len(part)==4 else 0x20
    if ITERATION>=16:
     # Fold ASCII letters only; OR 0x20 corrupts '_' in driver names.
     mask=sum(0x20<<(8*j) for j in range(0,len(part),2) if 0x61<=part[j]<=0x7a and part[j+1]==0)
    a.append(f'mov {reg},{typ} ptr [esi+{off}]; or {reg},{mask}; cmp {reg},{int.from_bytes(part,"little")}; jne module_next{n}')
   matches=sorted((key[3],ks[0]) for key,ks in driver_groups.items() if key[:3]==(name,checksum,image_size))
   if ITERATION>=15:tree(matches,f'driver_tree{n}','original')
   else:
    for site,k in matches:a.append(f'cmp eax,{site}; je h{k}')
   a.append(f'module_next{n}:')
  a.append('jmp original')
  if ITERATION>=19:
   # The live list may be initialized before every boot driver joins it.
   # Search the surviving boot list only after a complete live-list miss.
   a.extend([f'module_list_end: lea edx,[ebx+{head}]; cmp esi,edx; jne original',
    f'mov esi,[ebx+{ex["KeLoaderBlock"]}]; test esi,esi; jz original; cmp esi,edx; je original',
    'mov edi,[esi]; mov ecx,512; jmp module_loop'])
 else:a.append('jmp original')
 a.append('user_dispatch:')
 user_groups=collections.defaultdict(list)
 for k,x in enumerate(items):
  if x.get('domain')=='user':user_groups[x['preferred_base']+x['rva']].append(k)
 if ITERATION>=6:tree(sorted((ip,ks[0]) for ip,ks in user_groups.items()),'user_tree','original')
 else:
  for k,x in enumerate(items):
   if x.get('domain')=='user':a.append(f'cmp eax,{x["preferred_base"]+x["rva"]}; je h{k}')
  a.append('jmp original')
 def saved(reg,dst,user=False):return f'mov {dst},[ebp+0x74]' if reg=='esp' and user else f'lea {dst},[ebp+0x74]' if reg=='esp' else f'mov {dst},[ebp+{REG[reg]}]'
 for k,x in enumerate(items):
  a.append(f'h{k}: mov esi,[ebp+0x68]')
  user=x.get('domain')=='user'
  byte_miss='original'
  if user and ITERATION>=14:
   group=user_groups[x['preferred_base']+x['rva']];at=group.index(k)
   if at+1<len(group):byte_miss=f'h{group[at+1]}'
  if x.get('domain')=='driver' and ITERATION>=15:
   group=driver_groups[(x['module_name'],x['module']['checksum'],x['module']['image_size'],x['rva'])];at=group.index(k)
   if at+1<len(group):byte_miss=f'h{group[at+1]}'
  if user:
   # Check the user instruction mapping before reading its bytes. Since the
   # instruction already fetched, a nonresident code PTE is unexpected; retain
   # native #UD rather than dereferencing an unvalidated user address.
   assert (x['preferred_base']+x['rva'])%4096+x['size']<=4096
   a.extend(['mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original',
    'mov edx,esi; shr edx,10; and edx,0x3ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original'])
  if user and x.get('header_guard'):
   guard=x['header_guard'];nt=guard['nt_offset'];base=x['preferred_base']
   a.extend([f'mov edi,{base}',
    'mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz identity_missing',
    'test eax,0x80; jnz original; test eax,4; jz original',
    'mov edx,edi; shr edx,10; and edx,0x3ffffc; mov eax,[edx+0xc0000000]; test eax,1; jz identity_missing; test eax,4; jz original',
    'cmp word ptr [edi],0x5a4d; jne original',f'cmp dword ptr [edi+0x3c],{nt}; jne original',
    f'cmp dword ptr [edi+{nt}],0x4550; jne original',
    f'cmp dword ptr [edi+{nt+8}],{guard["timestamp"]}; jne original',
    f'cmp dword ptr [edi+{nt+0x34}],{base}; jne original',
    f'cmp dword ptr [edi+{nt+0x50}],{guard["image_size"]}; jne original',
    f'cmp dword ptr [edi+{nt+0x58}],{guard["checksum"]}; jne original'])
  b=bytes.fromhex(x['bytes']);o=0
  while o<len(b):
   n=4 if len(b)-o>=4 else 2 if len(b)-o>=2 else 1
   a.append(f'cmp { {1:"byte",2:"word",4:"dword"}[n] } ptr [esi+{o}],{int.from_bytes(b[o:o+n],"little")}; jne {byte_miss}');o+=n
  if x['op']=='native_ud_alias':
   # Copied MMX remains a native fault, at the original instruction address.
   # The BSWAP thunk has already restored GPRs, flags and SP before MMX.
   a.extend([f'mov edi,esi; sub edi,{x["rva"]}'])
   raw=bytes.fromhex(x['restore_bytes']);off=0
   while off<len(raw):
    n=4 if len(raw)-off>=4 else 2 if len(raw)-off>=2 else 1
    a.append(f'mov { {1:"byte",2:"word",4:"dword"}[n] } ptr [edi+{x["restore_rva"]+off}],{int.from_bytes(raw[off:off+n],"little")}');off+=n
   a.extend([f'lea eax,[edi+{x["original_fault_rva"]}]','mov [ebp+0x68],eax','jmp original']);continue
  if x['op']=='invlpg':
   a.extend(['mov eax,cr3; mov cr3,eax',f'inc dword ptr [ebx+{stats+28}]',f'add dword ptr [ebp+0x68],{x["size"]}','mov esp,ebp',f'jmp {cfg["ret"]}']);continue
  if x['op']=='bswap':
   a.extend([f'mov eax,[ebp+{REG[x["dest_register"]]}]','xchg al,ah; rol eax,16; xchg al,ah',f'mov [ebp+{REG[x["dest_register"]]}],eax',f'inc dword ptr [ebx+{stats+24}]',f'add dword ptr [ebp+0x68],{x["size"]}','mov esp,ebp',f'jmp {cfg["ret"]}']);continue
  if 'dest_register' in x:a.append(f'lea edi,[ebp+{REG[x["dest_register"]]}]')
  else:
   m=x['memory'];a.append(f'mov edi,{m["displacement"]&0xffffffff}')
   if m['base']:a.extend([saved(m['base'],'eax',user),'add edi,eax'])
   if m['index']:a.extend([saved(m['index'],'eax',user),f'shl eax,{ {1:0,2:1,4:2,8:3}[m["scale"]] }','add edi,eax'])
   if user:a.append(f'cmp edi,[ebx+{ex["MmUserProbeAddress"]}]; jae original')
   a.extend([f'mov [ebx+{stats+8}],edi',
    # Kernel routines may address pageable user buffers, but no low/null/kernel
    # boundary gap is admitted. Only ordinary writable RAM, never device MMIO.
    'cmp edi,0x10000; jb original',
    'cmp edi,0x80000000; jae high'+str(k),
    f'cmp edi,[ebx+{ex["MmUserProbeAddress"]}]; jae original',f'high{k}:',
    f'mov eax,edi; and eax,0xfff; cmp eax,{0xff8 if x["op"]=="cmpxchg8b" else 0xffc}; ja original',
    'mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz missing',
    'test eax,0x80; jnz original; test eax,2; jz protection',
    f'cmp edi,0x80000000; jae pde{k}; test eax,4; jz original; pde{k}:',
    'mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]',
    'test eax,1; jz missing'])
   if ITERATION>=7 and cfg['hook']==0x69d09:
    # W2K MP MmAccessFault tests software Write (0x800), whereas its
    # dirty handler sets hardware RW (0x2) only when Dirty (0x40) is clear.
    # A 386 supervisor store can set Dirty without setting RW, leaving the
    # valid, logically writable page at 0x861. Repeated synthetic #PF then
    # returns success without changing that PTE. Admit only resident, dirty,
    # supervisor kernel pages with Write, no COW and no prototype bit.
    # User mappings and clean pages still go through native #PF. No PTE writes.
    a.extend([f'test eax,2; jnz writable{k}',
     'cmp edi,0x80000000; jb protection',
     'mov edx,eax; and edx,0xe45; cmp edx,0x841; jne protection',
     f'writable{k}:'])
   else:a.append('test eax,2; jz protection')
   a.extend([
    f'cmp edi,0x80000000; jae pte{k}; test eax,4; jz original; pte{k}:',
    'and eax,0xfffff000; cmp eax,0x2000000; jae original',
    f'cmp eax,0xa0000; jb ram{k}; cmp eax,0x100000; jb original; ram{k}:'])
  if x['op']=='cmpxchg8b':
   # Both DWORDs are validated together as ordinary writable single-page RAM.
   # CLI is held from trap entry until the native IRETD return; one CPU only.
   # CMPXCHG8B changes ZF alone, unlike the 32-bit CMPXCHG arithmetic flags.
   a.extend(['mov eax,[edi]; mov edx,[edi+4]',f'cmp eax,[ebp+0x44]; jne cx8fail{k}',f'cmp edx,[ebp+0x3c]; jne cx8fail{k}',
    'mov ecx,[ebp+0x5c]; mov [edi],ecx; mov ecx,[ebp+0x40]; mov [edi+4],ecx',
    'or dword ptr [ebp+0x70],0x40',f'jmp cx8done{k}',f'cx8fail{k}: mov [edi],eax; mov [edi+4],edx; mov [ebp+0x44],eax; mov [ebp+0x3c],edx; and dword ptr [ebp+0x70],0xffffffbf',
    f'cx8done{k}: inc dword ptr [ebx+{stats+44}]',f'add dword ptr [ebp+0x68],{x["size"]}','mov esp,ebp',f'jmp {cfg["ret"]}'])
   continue
  src=REG[x['source_register']]
  if x['op']=='xadd':
   a.extend(['mov eax,[edi]; mov edx,eax',f'add edx,[ebp+{src}]','pushfd; pop ecx',f'mov [ebp+{src}],eax','mov [edi],edx',f'inc dword ptr [ebx+{stats+16}]'])
  else:
   writeback='mov [edi],eax; ' if ITERATION>=14 and 'memory' in x else ''
   a.extend(['mov eax,[ebp+0x44]; cmp eax,[edi]; pushfd; pop ecx',f'jne failed{k}',f'mov edx,[ebp+{src}]; mov [edi],edx',f'jmp flags{k}',f'failed{k}: mov eax,[edi]; {writeback}mov [ebp+0x44],eax',f'flags{k}: inc dword ptr [ebx+{stats+20}]'])
  a.extend([f'and ecx,{FLAGMASK}',f'and dword ptr [ebp+0x70],{(~FLAGMASK)&0xffffffff}','or [ebp+0x70],ecx',f'add dword ptr [ebp+0x68],{x["size"]}','mov esp,ebp',f'jmp {cfg["ret"]}'])
 a.extend(['identity_missing: mov eax,0; jmp pagefault','missing: mov eax,2; jmp pagefault','protection: mov eax,3',
  'pagefault: test byte ptr [ebp+0x6c],3; jz kernel_pf; or eax,4; kernel_pf:',
  f'inc dword ptr [ebx+{stats+32}]; mov [ebp+0x64],eax; mov cr2,edi; mov esp,ebp',f'jmp {cfg["pf"]}',
  f'original: inc dword ptr [ebx+{stats+12}]; cmp dword ptr [ebx+{stats+36}],0; jne native',
  f'mov eax,[ebp+0x68]; mov [ebx+{stats+36}],eax; mov eax,ebp; mov [ebx+{stats+40}],eax',
  f'lea edi,[ebx+{stats+64}]; mov esi,ebp; mov ecx,32; rep movs dword ptr es:[edi],dword ptr [esi]',
  f'native: test byte ptr [ebp+0x6c],1; jz {cfg["fallback"]}; jmp {cfg["fallthrough"]}'])
 return '\n'.join(a)

def build(name):
 cfg=CONFIG[name];data=(R/'expanded'/name).read_bytes();assert hashlib.sha256(data).hexdigest()==cfg['sha']
 p=pefile.PE(data=data);assert p.OPTIONAL_HEADER.ImageBase==0x400000
 assert p.get_data(cfg['hook'],6)==bytes.fromhex(cfg['original'])
 assert p.get_data(cfg['pf'],5)==bytes.fromhex('0f20d7803d')
 assert p.get_data(cfg['gate']-4,16)==bytes.fromhex('807e1803750f53535368860300006a5d')
 assert p.OPTIONAL_HEADER.SectionAlignment==p.OPTIONAL_HEADER.FileAlignment==0x40
 resource,last=p.sections[-2:];assert resource.Name.rstrip(b'\0')==b'.rsrc' and last.Name.rstrip(b'\0')==b'.reloc'
 assert resource.PointerToRawData+resource.SizeOfRawData==last.PointerToRawData==last.VirtualAddress
 items,rejected=collect(p);rva=last.VirtualAddress
 if ITERATION>=4:
  catalog=json.loads((R/'reports/module-instruction-catalog.json').read_text())
  if ITERATION>=8:catalog+=json.loads((R/'reports/iteration8-ksec-catalog.json').read_text())
  if ITERATION>=9:catalog+=json.loads((R/'reports/iteration9-win32k-catalog.json').read_text())
  if ITERATION>=10:catalog+=json.loads((R/'reports/iteration10-additional-catalog.json').read_text())
  if ITERATION>=11:catalog+=json.loads((R/'reports/iteration11-cx8-catalog.json').read_text())
  if ITERATION>=14:catalog+=json.loads((R/'reports/iteration14-setup-dll-catalog.json').read_text())
  if ITERATION>=15:catalog+=json.loads((R/'reports/iteration15-validated-catalog.json').read_text())
  if ITERATION>=16:catalog+=json.loads((R/'reports/iteration16-validated-catalog.json').read_text())
  if ITERATION>=18:catalog+=json.loads((R/'reports/iteration18-validated-catalog.json').read_text())
  for mod in catalog:
   user_modules=['ntdll.dll','kernel32.dll','csrsrv.dll']
   if ITERATION>=5:user_modules+=['autofmt.exe','untfs.dll','ufat.dll','ulib.dll','fmifs.dll']
   if ITERATION>=6:user_modules+=['autochk.exe']
   if ITERATION>=10:user_modules+=['winsrv.dll','advapi32.dll']
   if ITERATION>=14:user_modules+=[m['name'] for m in catalog if m.get('source_path','').startswith('v14-stage/')]
   driver_modules=['ntfs.sys','videoprt.sys','vga.dll']+(['ksecdd.sys'] if ITERATION>=8 else [])
   if ITERATION>=9:driver_modules+=['win32k.sys']
   domain=mod.get('domain') if ITERATION>=15 and mod.get('source_path','').startswith(('v15-audit/','v16-audit/','v18-audit/')) else 'user' if mod['name'] in user_modules else 'driver' if mod['name'] in driver_modules else None
   if not domain:continue
   source_path=mod.get('source_path',mod['name'])
   assert hashlib.sha256((R/'expanded'/source_path).read_bytes()).hexdigest()==mod['sha256']
   mp=pefile.PE(str(R/'expanded'/source_path));rel={e.rva for b in getattr(mp,'DIRECTORY_ENTRY_BASERELOC',[]) for e in b.entries if e.type==3}
   for item in mod['items']:
    if ITERATION>=14 and domain=='user' and item['op']=='invlpg':
     rejected.append(dict(item,module_name=mod['name'],reason='Privileged opcode is not a user-mode compatibility site'));continue
    operand_relocations=[a for a in rel if a<item['rva']+item['size'] and a+4>item['rva']]
    if operand_relocations and not all(item['rva']<=a and a+4<=item['rva']+item['size'] for a in operand_relocations):
     # Executable sections can also contain data: AUTOCHK has a relocated
     # pointer whose first two bytes happen to decode as BSWAP ECX.
     rejected.append(dict(item,module_name=mod['name'],reason='Partial relocated DWORD overlap; not a validated instruction'))
     continue
    # User dispatch admits only the preferred EIP and unchanged original bytes.
    # A relocated instruction cannot pass that guard. Driver bases are dynamic,
    # so their relocated operands still need a separate relocated-byte guard.
    assert not operand_relocations or (ITERATION>=6 and domain=='user'),'Instruction relocation needs a separate guard'
    entry=dict(item,domain=domain,module_name=mod['name'],preferred_base=mod['preferred_base'],instruction_relocations=operand_relocations,module={k:mod[k] for k in ['checksum','image_size','sha256']})
    if ITERATION>=18 and mod.get('header_guard'):entry['header_guard']=mod['header_guard']
    if ITERATION>=10:
     entry['source_path']=source_path
     semantics=['rva','size','bytes','op','source_register','dest_register','memory']
     if ITERATION>=15 and domain=='driver' and any(x.get('domain')=='driver' and x.get('module_name')==entry['module_name'] and x.get('module')==entry['module'] and all(x.get(k)==entry.get(k) for k in semantics) for x in items):continue
     duplicate=next((x for x in items if domain=='user' and x.get('domain')=='user' and x['preferred_base']+x['rva']==entry['preferred_base']+entry['rva'] and (ITERATION<14 or all(x.get(k)==entry.get(k) for k in item))),None)
     if duplicate:
      assert all(duplicate.get(k)==entry.get(k) for k in item),'Different bytes/semantics at aliased user EIP'
      duplicate.setdefault('equivalent_sources',[]).append(source_path);continue
    items.append(entry)
 if ITERATION>=27:
  direct=json.loads((OUT/'direct-drivers.json').read_text())
  by_sha={d['original_sha256']:d for d in direct['modules'] if d.get('path')}
  for x in items:
   if x.get('domain')=='driver' and x['module']['sha256'] in by_sha:
    d=by_sha[x['module']['sha256']]
    x['module']['compatible_images']=[{k:d[k] for k in ('checksum','image_size','sha256')}]
  if ITERATION>=29:
   for digest,d in by_sha.items():
    source=next(x for x in items if x.get('domain')=='driver' and x['module']['sha256']==digest)
    binary=Path(d['path']).read_bytes();assert hashlib.sha256(binary).hexdigest()==d['sha256']
    image=pefile.PE(data=binary)
    for alias in d.get('native_ud_aliases',[]):
     assert image.get_data(alias['rva'],alias['size']).hex()==alias['bytes']
     items.append(dict(alias,domain='driver',module_name=source['module_name'],module=source['module'],source_path=source['source_path']))
 user_ips=[x['preferred_base']+x['rva'] for x in items if x.get('domain')=='user']
 assert ITERATION>=14 or len(user_ips)==len(set(user_ips)), 'Aliased user instruction addresses need a separate dispatch guard'
 reserve=0x60000 if ITERATION>=4 else 0x30000
 if ITERATION>=14:reserve=align(max(reserve,len(items)*512),0x1000)
 stats=rva+reserve
 asm=assembly(p,rva,items,cfg,stats);code=bytes(Ks(KS_ARCH_X86,KS_MODE_32).asm(asm,addr=rva)[0])
 cr4_patches=[]
 if ITERATION>=9:
  from cr4_diagnostic_patch import append_thunks
  code,cr4_patches=append_thunks(p,name,rva,code)
 cow_patch={}
 if ITERATION>=10:
  from cow_user_patch import append_wrapper
  code,cow_patch=append_wrapper(p,name,rva,code)
 direct_kernel=None
 if ITERATION>=27:
  if ITERATION>=29:from advanced_kernel_386 import append_kernel_backend
  else:from direct_386_backend import append_kernel_backend
  code,direct_kernel=append_kernel_backend(p,name,rva,code,items,cfg)
 assert len(code)<reserve
 decoded=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(code,rva));assert sum(i.size for i in decoded)==len(code)
 assert not any(i.mnemonic.removeprefix('lock ') in ['xadd','cmpxchg','bswap','invlpg','cpuid','cmpxchg8b'] for i in decoded)
 shift=align(reserve+256,0x40);newrel=rva+shift
 relbytes=data[last.PointerToRawData:last.PointerToRawData+last.SizeOfRawData]
 assert last.PointerToRawData+last.SizeOfRawData==len(data)
 assert all(e.rva<rva for b in p.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type)
 out=bytearray(data[:rva]+bytes(shift)+relbytes);out[rva:rva+len(code)]=code
 def setf(s,f,v):struct.pack_into('<I',out,s.get_field_absolute_offset(f),v)
 out[resource.get_file_offset():resource.get_file_offset()+8]=b'.386fix\0'
 setf(resource,'Misc_VirtualSize',newrel-resource.VirtualAddress);setf(resource,'SizeOfRawData',newrel-resource.PointerToRawData)
 setf(resource,'Characteristics',(resource.Characteristics|0x68000020)&~0x02000000)
 setf(last,'VirtualAddress',newrel);setf(last,'PointerToRawData',newrel)
 setf(p.OPTIONAL_HEADER.DATA_DIRECTORY[5],'VirtualAddress',newrel)
 setf(p.OPTIONAL_HEADER,'SizeOfCode',p.OPTIONAL_HEADER.SizeOfCode+shift)
 setf(p.OPTIONAL_HEADER,'SizeOfImage',align(newrel+max(last.Misc_VirtualSize,last.SizeOfRawData),0x40))
 off=p.get_offset_from_rva(cfg['hook']);out[off:off+6]=b'\xe9'+struct.pack('<i',rva-cfg['hook']-5)+b'\x90'
 out[p.get_offset_from_rva(cfg['gate'])]=0xeb
 if direct_kernel:
  at=p.get_offset_from_rva(direct_kernel['gate_rva'])
  out[at:at+6]=bytes.fromhex(direct_kernel['gate_bytes'])
 for patch in cr4_patches:
  site=patch['site_rva'];off=p.get_offset_from_rva(site);n=len(bytes.fromhex(patch['original_bytes']))
  out[off:off+n]=b'\xe9'+struct.pack('<i',patch['thunk_rva']-site-5)+b'\x90'*(n-5)
 if cow_patch:
  site=cow_patch['cow_pf_call_rva'];off=p.get_offset_from_rva(site)
  out[off:off+5]=b'\xe8'+struct.pack('<i',cow_patch['cow_wrapper_rva']-site-5)
 q=pefile.PE(data=bytes(out));setf(q.OPTIONAL_HEADER,'CheckSum',q.generate_checksum());q=pefile.PE(data=bytes(out));assert q.verify_checksum()
 assert q.get_data(newrel,last.SizeOfRawData)==relbytes
 manifest=dict(name=name,config=cfg,shim_rva=rva,shim_size=len(code),stats_rva=stats,stats_fields=['ud_count','last_eip','last_address','native_fallback','xadd','cmpxchg','bswap','invlpg','native_page_fault','first_native_eip','first_native_frame'],items=items,rejected=rejected,output_sha256=hashlib.sha256(out).hexdigest(),instruction_counts=dict(collections.Counter(x['op'] for x in items)),relocation_rva=newrel,scope='Exact kernel image, single family-3 CPU, 32-bit arithmetic and BSWAP. Kernel-mode execution; single-page RAM operands. Native #UD fallback and #PF retry.')
 if cr4_patches:manifest['diagnostic_cr4_patches']=cr4_patches
 if cow_patch:manifest.update(cow_patch)
 if direct_kernel:manifest['direct_privileged_backend']=direct_kernel
 if ITERATION>=11:
  manifest['stats_fields'].append('cmpxchg8b')
  manifest['cx8_scope']='Exact NTDLL sites; single CPU family 3; ordinary writable RAM; complete eight-byte operand within one page; preserve all flags except ZF; native page-fault retry before any operand write.'
 if ITERATION>=14:
  manifest['setup_dll_catalog']='reports/iteration14-setup-dll-catalog.json'
  manifest['cmpxchg_memory_failure_writeback']=True
  manifest['user_alias_policy']='Balanced preferred-address dispatch; exact instruction-byte alternatives at shared addresses. Native fallback for relocated/mismatched sites.'
  manifest['scope']='One family-3 CPU: exact kernel, driver and validated installed/CD user-module sites; XADD/CMPXCHG/BSWAP and three NTDLL CX8 sites. Ordinary single-page RAM; native #UD fallback and native #PF retry. Not an exhaustive proof for dynamically generated or rebased code.'
 if ITERATION>=15:
  manifest['audit_catalog']='reports/iteration15-validated-catalog.json'
  manifest['cx8_scope']='Exact NTDLL sites and reviewed TCPIP helper; one family-3 CPU; writable ordinary RAM within one page; preserve non-ZF flags; native fault retry.'
  manifest['driver_dispatch_policy']='Exact module name/checksum/size, balanced RVA tree, exact byte alternatives; instruction relocations excluded with reasons.'
  manifest['scope']='One family-3 CPU, ordinary single-page RAM; expanded validated driver sites, ESENT atomics and TCPIP CX8 helper. Native #UD fallback and #PF retry; preferred-base user modules only. Unsupported/unresolved sites retained in review report.'
 if ITERATION>=16:
  manifest['audit_catalog']='reports/iteration16-validated-catalog.json'
  manifest['context_review']='reports/iteration16-context-review.json'
  manifest['scope']='v15 coverage plus independently decoded driver/function sites, including AFD RVA 0x1166d. Exact image identity and bytes, one family-3 CPU, ordinary single-page RAM; native #UD/#PF fallback. Review accounts for every installed SYS; static coverage is not proof of complete installation.'
 if ITERATION>=18:
  manifest['new_user_catalog']='reports/iteration18-validated-catalog.json'
  manifest['new_user_identity_policy']='Preferred base, PE checksum/timestamp/size and exact instruction bytes; nonresident identity header uses native read-page-fault retry.'
 OUT.mkdir(exist_ok=True);assert not (OUT/(name+'.manifest.json')).exists()
 (OUT/name).write_bytes(out);(OUT/(name+'.shim.asm')).write_text(asm);(OUT/(name+'.shim.bin')).write_bytes(code)
 (OUT/(name+'.manifest.json')).write_text(json.dumps(manifest,indent=2))
 print(name,len(code),manifest['instruction_counts'],'rejected',len(rejected),flush=True)
 return manifest
if __name__=='__main__':
 for name in CONFIG:build(name)
