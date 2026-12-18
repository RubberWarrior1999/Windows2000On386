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
OUT=R/'installer-v3'
REG={'eax':0x44,'ecx':0x40,'edx':0x3c,'ebx':0x5c,'ebp':0x60,'esi':0x58,'edi':0x54}
FLAGMASK=0x8d5
CONFIG={
 'ntkrnlmp.exe':dict(sha='0475b4d13494a377af1cbcc6b3a9f20074460424a97c260766b1c8e1effc2c81',hook=0x69d09,original='f6456c017457',fallback=0x69d66,fallthrough=0x69d0f,ret=0x68a70,pf=0x6b05c,gate=0x15742e),
 'ntoskrnl.exe':dict(sha='84172dbd7e148dcf6e87c2e75e0c8716b3afcb6041b39802f63fd7fb67d7a152',hook=0x6695a,original='f6456c017453',fallback=0x669b3,fallthrough=0x66960,ret=0x656dc,pf=0x67ca8,gate=0x1523a1)}
def align(x,a):return (x+a-1)//a*a
def collect(p):
 md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;md.skipdata=True;items=[];rejected=[]
 for sec in p.sections:
  if not sec.Characteristics&0x20000000:continue
  for i in md.disasm(sec.get_data(),sec.VirtualAddress):
   op=i.mnemonic.removeprefix('lock ')
   if op not in ['xadd','cmpxchg','bswap','invlpg']:continue
   x=dict(rva=i.address,size=i.size,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str,op=op)
   try:
    if op=='invlpg':assert len(i.operands)==1 and i.operands[0].type==X86_OP_MEM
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
    'cmp word ptr [ebp+0x6c],8; jne original',
    'cmp byte ptr fs:[0x138],3; jne original',
    f'cmp byte ptr [ebx+{ex["KeNumberProcessors"]}],1; ja original',
    'sub eax,ebx']
 for k,x in enumerate(items):a.append(f'cmp eax,{x["rva"]}; je h{k}')
 a.append('jmp original')
 def saved(reg,dst):return f'lea {dst},[ebp+0x74]' if reg=='esp' else f'mov {dst},[ebp+{REG[reg]}]'
 for k,x in enumerate(items):
  a.append(f'h{k}: mov esi,[ebp+0x68]')
  b=bytes.fromhex(x['bytes']);o=0
  while o<len(b):
   n=4 if len(b)-o>=4 else 2 if len(b)-o>=2 else 1
   a.append(f'cmp { {1:"byte",2:"word",4:"dword"}[n] } ptr [esi+{o}],{int.from_bytes(b[o:o+n],"little")}; jne original');o+=n
  if x['op']=='invlpg':
   a.extend(['mov eax,cr3; mov cr3,eax',f'inc dword ptr [ebx+{stats+28}]',f'add dword ptr [ebp+0x68],{x["size"]}','mov esp,ebp',f'jmp {cfg["ret"]}']);continue
  if x['op']=='bswap':
   a.extend([f'mov eax,[ebp+{REG[x["dest_register"]]}]','xchg al,ah; rol eax,16; xchg al,ah',f'mov [ebp+{REG[x["dest_register"]]}],eax',f'inc dword ptr [ebx+{stats+24}]',f'add dword ptr [ebp+0x68],{x["size"]}','mov esp,ebp',f'jmp {cfg["ret"]}']);continue
  if 'dest_register' in x:a.append(f'lea edi,[ebp+{REG[x["dest_register"]]}]')
  else:
   m=x['memory'];a.append(f'mov edi,{m["displacement"]&0xffffffff}')
   if m['base']:a.extend([saved(m['base'],'eax'),'add edi,eax'])
   if m['index']:a.extend([saved(m['index'],'eax'),f'shl eax,{ {1:0,2:1,4:2,8:3}[m["scale"]] }','add edi,eax'])
   a.extend([f'mov [ebx+{stats+8}],edi',
    # Kernel routines may address pageable user buffers, but no low/null/kernel
    # boundary gap is admitted. Only ordinary writable RAM, never device MMIO.
    'cmp edi,0x10000; jb original',
    'cmp edi,0x80000000; jae high'+str(k),
    f'cmp edi,[ebx+{ex["MmUserProbeAddress"]}]; jae original',f'high{k}:',
    'mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original',
    'mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz missing',
    'test eax,0x80; jnz original; test eax,2; jz protection',
    f'cmp edi,0x80000000; jae pde{k}; test eax,4; jz original; pde{k}:',
    'mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]',
    'test eax,1; jz missing; test eax,2; jz protection',
    f'cmp edi,0x80000000; jae pte{k}; test eax,4; jz original; pte{k}:',
    'and eax,0xfffff000; cmp eax,0x2000000; jae original',
    f'cmp eax,0xa0000; jb ram{k}; cmp eax,0x100000; jb original; ram{k}:'])
  src=REG[x['source_register']]
  if x['op']=='xadd':
   a.extend(['mov eax,[edi]; mov edx,eax',f'add edx,[ebp+{src}]','pushfd; pop ecx',f'mov [ebp+{src}],eax','mov [edi],edx',f'inc dword ptr [ebx+{stats+16}]'])
  else:
   a.extend(['mov eax,[ebp+0x44]; cmp eax,[edi]; pushfd; pop ecx',f'jne failed{k}',f'mov edx,[ebp+{src}]; mov [edi],edx',f'jmp flags{k}',f'failed{k}: mov eax,[edi]; mov [ebp+0x44],eax',f'flags{k}: inc dword ptr [ebx+{stats+20}]'])
  a.extend([f'and ecx,{FLAGMASK}',f'and dword ptr [ebp+0x70],{(~FLAGMASK)&0xffffffff}','or [ebp+0x70],ecx',f'add dword ptr [ebp+0x68],{x["size"]}','mov esp,ebp',f'jmp {cfg["ret"]}'])
 a.extend(['missing: mov eax,2; jmp pagefault','protection: mov eax,3',
  f'pagefault: inc dword ptr [ebx+{stats+32}]; mov [ebp+0x64],eax; mov cr2,edi; mov esp,ebp',f'jmp {cfg["pf"]}',
  f'original: inc dword ptr [ebx+{stats+12}]; cmp dword ptr [ebx+{stats+36}],0; jne native',
  f'mov eax,[ebp+0x68]; mov [ebx+{stats+36}],eax; mov eax,ebp; mov [ebx+{stats+40}],eax',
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
 stats=rva+0x30000 # constant independent of assembly length; reserved zero data
 asm=assembly(p,rva,items,cfg,stats);code=bytes(Ks(KS_ARCH_X86,KS_MODE_32).asm(asm,addr=rva)[0]);assert len(code)<0x30000
 decoded=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(code,rva));assert sum(i.size for i in decoded)==len(code)
 assert not any(i.mnemonic.removeprefix('lock ') in ['xadd','cmpxchg','bswap','invlpg','cpuid','cmpxchg8b'] for i in decoded)
 shift=align(0x30000+64,0x40);newrel=rva+shift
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
 q=pefile.PE(data=bytes(out));setf(q.OPTIONAL_HEADER,'CheckSum',q.generate_checksum());q=pefile.PE(data=bytes(out));assert q.verify_checksum()
 assert q.get_data(newrel,last.SizeOfRawData)==relbytes
 manifest=dict(name=name,config=cfg,shim_rva=rva,shim_size=len(code),stats_rva=stats,stats_fields=['ud_count','last_eip','last_address','native_fallback','xadd','cmpxchg','bswap','invlpg','native_page_fault','first_native_eip','first_native_frame'],items=items,rejected=rejected,output_sha256=hashlib.sha256(out).hexdigest(),instruction_counts=dict(collections.Counter(x['op'] for x in items)),relocation_rva=newrel,scope='Exact kernel image, single family-3 CPU, 32-bit arithmetic and BSWAP. Kernel-mode execution; single-page RAM operands. Native #UD fallback and #PF retry.')
 OUT.mkdir(exist_ok=True);assert not (OUT/(name+'.manifest.json')).exists()
 (OUT/name).write_bytes(out);(OUT/(name+'.shim.asm')).write_text(asm);(OUT/(name+'.shim.bin')).write_bytes(code)
 (OUT/(name+'.manifest.json')).write_text(json.dumps(manifest,indent=2))
 print(name,len(code),manifest['instruction_counts'],'rejected',len(rejected),flush=True)
 return manifest
if __name__=='__main__':
 for name in CONFIG:build(name)
