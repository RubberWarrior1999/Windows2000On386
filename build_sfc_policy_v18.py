"""Exact SHA-256 compatibility policy at SFC's two private WinVerifyTrust calls.

Not a Microsoft signature or global WinVerifyTrust bypass. Native successes and
all unlisted/mismatched files retain native policy. No guest writes.
"""
from pathlib import Path
import sys,struct,json,hashlib,uuid
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'xp486-cpuid/tools/python'),str(R.parent/'nt4-386-audit/tools/python')]
import pefile
from keystone import Ks,KS_ARCH_X86,KS_MODE_32
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

INITIAL=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]
K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]

def swap(reg='eax'):
 assert reg=='eax'
 return 'xchg al,ah; rol eax,16; xchg al,ah'

def sha_assembly():
 # stdcall(state[8], block[64], constants[64]); only 386 instructions.
 w=-332;v=[-76+4*i for i in range(8)];A,B,C,D,E,F,G,H=v
 a=['push ebp; mov ebp,esp; push ebx; push esi; push edi; sub esp,320',
    'mov esi,[ebp+12]; xor ecx,ecx','words: mov eax,[esi+ecx*4]',swap(),
    f'mov [ebp+ecx*4+{w}],eax; inc ecx; cmp ecx,16; jb words',
    'expand:',f'mov eax,[ebp+ecx*4+{w-60}]; mov edx,eax; ror edx,7; mov ebx,eax; ror ebx,18; xor edx,ebx; shr eax,3; xor edx,eax',
    f'mov eax,[ebp+ecx*4+{w-8}]; mov ebx,eax; ror ebx,17; mov esi,eax; ror esi,19; xor ebx,esi; shr eax,10; xor ebx,eax',
    f'add edx,ebx; add edx,[ebp+ecx*4+{w-64}]; add edx,[ebp+ecx*4+{w-28}]; mov [ebp+ecx*4+{w}],edx',
    'inc ecx; cmp ecx,64; jb expand','mov esi,[ebp+8]']
 for i,off in enumerate(v):a.append(f'mov eax,[esi+{i*4}]; mov [ebp+{off}],eax')
 a+=['mov edi,[ebp+16]; xor esi,esi','round:',
     f'mov eax,[ebp+{E}]; mov ecx,eax; ror ecx,6; mov edx,eax; ror edx,11; xor ecx,edx; ror eax,25; xor ecx,eax',
     f'mov ebx,[ebp+{H}]; add ebx,ecx; mov eax,[ebp+{E}]; mov edx,[ebp+{F}]; and edx,eax; not eax; and eax,[ebp+{G}]; xor edx,eax; add ebx,edx',
     f'add ebx,[edi+esi*4]; add ebx,[ebp+esi*4+{w}]; mov [ebp-44],ebx',
     f'mov eax,[ebp+{A}]; mov ecx,eax; ror ecx,2; mov edx,eax; ror edx,13; xor ecx,edx; ror eax,22; xor ecx,eax',
     f'mov eax,[ebp+{A}]; mov edx,[ebp+{B}]; mov ebx,eax; and ebx,[ebp+{C}]; and eax,edx; and edx,[ebp+{C}]; xor eax,edx; xor eax,ebx; add ecx,eax; add ecx,[ebp-44]']
 for dst,src in [(H,G),(G,F),(F,E)]:a.append(f'mov eax,[ebp+{src}]; mov [ebp+{dst}],eax')
 a.append(f'mov eax,[ebp+{D}]; add eax,[ebp-44]; mov [ebp+{E}],eax')
 for dst,src in [(D,C),(C,B),(B,A)]:a.append(f'mov eax,[ebp+{src}]; mov [ebp+{dst}],eax')
 a += [f'mov [ebp+{A}],ecx','inc esi; cmp esi,64; jb round','mov edi,[ebp+8]']
 for i,off in enumerate(v):a.append(f'mov eax,[ebp+{off}]; add [edi+{i*4}],eax')
 a+=['lea esp,[ebp-12]; pop edi; pop esi; pop ebx; pop ebp; ret 12']
 return '\n'.join(a)

def wrapper_assembly(rva,sha_rva,k_rva,table_rva,count,apis,checksum_offset):
 # Stack: handle -16, entry -20, native result -24, pathname -28,
 # bytes read -32, length -36, offset -40, tail -44, request -48, size high -52.
 call=lambda n:f'call dword ptr [ebx+{apis[n]}]'
 a=['push ebp; mov ebp,esp; push ebx; push esi; push edi',
    'sub esp,4096; or dword ptr [esp],0; sub esp,1024; cld',
    f'call anchor; anchor: pop ebx; sub ebx,{rva+24}',
    # anchor constant is patched from its actual encoded position below.
    'push dword ptr [ebp+16]; push dword ptr [ebp+12]; push dword ptr [ebp+8]',call('WinVerifyTrust'),
    'mov [ebp-24],eax; test eax,eax; jz done',
    'mov esi,[ebp+12]; test esi,esi; jz done']
 guid=uuid.UUID('f750e6c3-38ee-11d1-85e5-00c04fc295ee').bytes_le
 for i in range(4):a.append(f'cmp dword ptr [esi+{i*4}],{int.from_bytes(guid[i*4:i*4+4],"little")}; jne done')
 a+=['mov esi,[ebp+16]; test esi,esi; jz done; cmp dword ptr [esi],0x2c; jb done',
     'mov eax,[esi+20]; mov esi,[esi+24]; test esi,esi; jz done; cmp eax,1; je file_info; cmp eax,2; jne done',
     'mov esi,[esi+16]; jmp path_ready','file_info: mov esi,[esi+4]',
     'path_ready: test esi,esi; jz done; mov [ebp-28],esi; mov edi,esi; xor ecx,ecx',
     'scan_path: mov ax,[esi]; test ax,ax; jz basename_ready; inc ecx; cmp ecx,260; ja done',
     "cmp ax,92; je delimiter; cmp ax,47; jne path_next",'delimiter: lea edi,[esi+2]',
     'path_next: add esi,2; jmp scan_path','basename_ready: mov esi,edi',
     f'lea edi,[ebx+{table_rva}]; mov ecx,{count}','entry_loop: xor edx,edx',
     'name_loop: movzx eax,word ptr [esi+edx*2]; cmp ax,65; jb folded; cmp ax,90; ja folded; or ax,32',
     'folded: cmp ax,[edi+edx*2]; jne next_entry; test ax,ax; jz entry_found; inc edx; cmp edx,16; jb name_loop',
     'next_entry: add edi,72; dec ecx; jnz entry_loop; jmp done',
     'entry_found: mov [ebp-20],edi',
     'push 0; push 0x08000000; push 3; push 0; push 1; push 0x80000000; push dword ptr [ebp-28]',call('CreateFileW'),
     'cmp eax,-1; je done; mov [ebp-16],eax; mov dword ptr [ebp-52],0',
     'lea edx,[ebp-52]; push edx; push eax',call('GetFileSize'),
     'cmp dword ptr [ebp-52],0; jne close; cmp eax,[edi+32]; jne close; mov [ebp-36],eax; mov dword ptr [ebp-40],0']
 for i,value in enumerate(INITIAL):a.append(f'mov dword ptr [ebp+{-256+i*4}],{value}')
 a+=['read_loop: mov eax,[ebp-36]; sub eax,[ebp-40]; test eax,eax; jz pad; cmp eax,4096; jbe request_ready; mov eax,4096',
     'request_ready: mov [ebp-48],eax; push 0; lea edx,[ebp-32]; push edx; push eax; lea edx,[ebp-4608]; push edx; push dword ptr [ebp-16]',call('ReadFile'),
     'test eax,eax; jz close; mov ecx,[ebp-32]; cmp ecx,[ebp-48]; jne close; test ecx,ecx; jz close',
     'mov edi,[ebp-20]; mov eax,[edi+68]; test eax,eax; jz blocks',
     # Self hash excludes the embedded digest and the PE checksum only.
     'sub eax,[ebp-40]; jb checksum_mask; lea edx,[eax+32]; cmp edx,[ebp-32]; ja checksum_mask',
     'lea esi,[ebp+eax-4608]; xor ecx,ecx',
     'self_field: mov eax,[esi+ecx*4]; cmp eax,[edi+ecx*4+36]; jne close; inc ecx; cmp ecx,8; jb self_field',
     'mov edi,esi; xor eax,eax; mov ecx,8; rep stosd',
     f'checksum_mask: mov eax,{checksum_offset}; sub eax,[ebp-40]; jb blocks; lea edx,[eax+4]; cmp edx,[ebp-32]; ja blocks; mov dword ptr [ebp+eax-4608],0',
     'blocks: mov edi,[ebp-32]; and edi,63; mov [ebp-44],edi; mov edi,[ebp-32]; shr edi,6; lea esi,[ebp-4608]; test edi,edi; jz tail',
     f'block_loop: lea eax,[ebx+{k_rva}]; push eax; push esi; lea eax,[ebp-256]; push eax; call {sha_rva}',
     'add esi,64; dec edi; jnz block_loop',
     'tail: lea edi,[ebp-4608]; mov ecx,[ebp-44]; rep movsb; mov eax,[ebp-32]; add [ebp-40],eax; jmp read_loop',
     'pad: lea esi,[ebp-4608]; mov ecx,[ebp-44]; mov byte ptr [esi+ecx],128; inc ecx; mov edx,64; cmp ecx,56; jbe pad_size; mov edx,128',
     'pad_size: lea edi,[esi+ecx]; sub edx,ecx; xor eax,eax; mov ecx,edx; rep stosb',
     'mov eax,[ebp-36]; mov edx,eax; shl eax,3; mov [ebp-56],eax; mov eax,edx; shr eax,29',swap(),
     'mov [edi-8],eax; mov eax,[ebp-56]',swap(),'mov [edi-4],eax',
     f'lea eax,[ebx+{k_rva}]; push eax; push esi; lea eax,[ebp-256]; push eax; call {sha_rva}',
     'cmp dword ptr [ebp-44],55; jbe compare_digest',
     f'lea eax,[ebx+{k_rva}]; push eax; lea eax,[esi+64]; push eax; lea eax,[ebp-256]; push eax; call {sha_rva}',
     'compare_digest: mov edi,[ebp-20]']
 for i in range(8):a += [f'mov eax,[ebp+{-256+i*4}]',swap(),f'cmp eax,[edi+{36+i*4}]; jne close']
 a+=['mov dword ptr [ebp-24],0','close: push dword ptr [ebp-16]',call('CloseHandle'),
     'done: mov eax,[ebp-24]; lea esp,[ebp-12]; pop edi; pop esi; pop ebx; pop ebp; ret 12']
 return '\n'.join(a)

def assemble(text,address):return bytes(Ks(KS_ARCH_X86,KS_MODE_32).asm(text,addr=address)[0])

def build(iteration=18):
 O=R/f'installer-v{iteration}';source=R/'reports/xp-vs-w2k-sfc-20261013T023640Z/w2k-WINNT.1_SYSTEM32_SFC.DLL'
 data=source.read_bytes();assert hashlib.sha256(data).hexdigest()=='6088929b5e68c3bfb1961a724b7c5d9cbd2b95986dd0bdf807a736d5a4ddc8d6'
 p=pefile.PE(data=data);base=p.OPTIONAL_HEADER.ImageBase;align=lambda x,a:(x+a-1)//a*a
 raw_at=align(len(data),p.OPTIONAL_HEADER.FileAlignment);rva=align(p.OPTIONAL_HEADER.SizeOfImage,p.OPTIONAL_HEADER.SectionAlignment)
 sha_rva,k_rva,table_rva,imports_rva,relocs_rva=rva+0x1000,rva+0x1800,rva+0x1900,rva+0x2000,rva+0x2400
 apis={i.name.decode():i.address-base for d in p.DIRECTORY_ENTRY_IMPORT for i in d.imports if i.name}
 descriptors=b''.join(d.struct.__pack__() for d in p.DIRECTORY_ENTRY_IMPORT)
 imp_size=len(descriptors)+40;ilt=imports_rva+imp_size;iat=ilt+8;dll=iat+8;hint=dll+16
 apis.update(ReadFile=iat,WinVerifyTrust=0x10f00)
 imp=descriptors+struct.pack('<5I',ilt,0,0,dll,iat)+bytes(20)+struct.pack('<2I',hint,0)+struct.pack('<2I',hint,0)+b'KERNEL32.dll\0'.ljust(16,b'\0')+b'\0\0ReadFile\0'
 files=[('ntoskrnl.exe',O/'ntoskrnl.exe'),('ntkrnlmp.exe',O/'ntkrnlmp.exe'),('lsasrv.dll',R/'installer-v13/lsasrv.dll'),('syssetup.dll',R/'reports/v17-watch-20261013T025953Z/SYSSETUP.DLL')]
 table=bytearray();entries=[]
 for name,path in files:
  raw=path.read_bytes();entries.append(dict(name=name,path=str(path),size=len(raw),sha256=hashlib.sha256(raw).hexdigest(),normalization=None))
  table+=name.encode('utf-16le').ljust(32,b'\0')+struct.pack('<I',len(raw))+hashlib.sha256(raw).digest()+struct.pack('<I',0)
 output_size=raw_at+0x4000;self_offset=raw_at+0x1900+len(table)+36
 table+=b's\0f\0c\0.\0d\0l\0l\0'.ljust(32,b'\0')+struct.pack('<I',output_size)+bytes(32)+struct.pack('<I',self_offset)
 checksum=p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
 wrapper=wrapper_assembly(rva,sha_rva,k_rva,table_rva,5,apis,checksum)
 code=assemble(wrapper,rva)
 # Resolve the PIC anchor from its real CALL boundary, never from a guessed length.
 md=Cs(CS_ARCH_X86,CS_MODE_32);first=next(i for i in md.disasm(code,rva) if i.mnemonic=='call')
 wrapper=wrapper.replace(f'sub ebx,{rva+24}',f'sub ebx,{first.address+first.size}')
 code=assemble(wrapper,rva);sha_code=assemble(sha_assembly(),sha_rva)
 assert len(code)<0x1000 and len(sha_code)<0x800
 for payload,at in [(code,rva),(sha_code,sha_rva)]:
  decoded=list(md.disasm(payload,at));assert sum(i.size for i in decoded)==len(payload)
  assert not any(i.mnemonic.startswith(('bswap','cmpxchg','xadd','cmov')) for i in decoded)
 reloc=bytearray()
 for block in p.DIRECTORY_ENTRY_BASERELOC:
  values=[((e.type<<12)|(e.rva-block.struct.VirtualAddress)) for e in block.entries if e.type and e.rva not in [0x9715,0x9785]]
  if not values:continue
  if len(values)%2:values.append(0)
  reloc+=struct.pack('<II',block.struct.VirtualAddress,8+2*len(values))+struct.pack('<'+'H'*len(values),*values)
 assert len(reloc)<=0x1c00 and len(imp)<0x400
 result=bytearray(data.ljust(raw_at,b'\0')+bytes(0x4000))
 for off,payload in [(0,code),(0x1000,sha_code),(0x1800,struct.pack('<64I',*K)),(0x1900,table),(0x2000,imp),(0x2400,reloc)]:result[raw_at+off:raw_at+off+len(payload)]=payload
 header=p.sections[-1].get_file_offset()+40;assert header+40<=p.OPTIONAL_HEADER.SizeOfHeaders and data[header:header+40]==bytes(40)
 result[header:header+40]=struct.pack('<8s6I2HI',b'.386pol\0',0x4000,rva,0x4000,raw_at,0,0,0,0,0x60000020)
 def set32(s,k,v):struct.pack_into('<I',result,s.get_field_absolute_offset(k),v)
 struct.pack_into('<H',result,p.FILE_HEADER.get_field_absolute_offset('NumberOfSections'),len(p.sections)+1)
 set32(p.OPTIONAL_HEADER,'SizeOfImage',align(rva+0x4000,4096));set32(p.OPTIONAL_HEADER,'SizeOfCode',p.OPTIONAL_HEADER.SizeOfCode+0x4000)
 for idx,va,size in [(1,imports_rva,imp_size),(5,relocs_rva,len(reloc)),(4,0,0)]:
  set32(p.OPTIONAL_HEADER.DATA_DIRECTORY[idx],'VirtualAddress',va);set32(p.OPTIONAL_HEADER.DATA_DIRECTORY[idx],'Size',size)
 for site in [0x9713,0x9783]:
  assert p.get_data(site,6)==bytes.fromhex('ff15000f9976')
  at=p.get_offset_from_rva(site);result[at:at+6]=b'\xe8'+struct.pack('<i',rva-site-5)+b'\x90'
 struct.pack_into('<I',result,checksum,0)
 own_digest=hashlib.sha256(result).digest();result[self_offset:self_offset+32]=own_digest
 q=pefile.PE(data=bytes(result));struct.pack_into('<I',result,checksum,q.generate_checksum());q=pefile.PE(data=bytes(result));assert q.verify_checksum()
 normalized=bytearray(result);normalized[self_offset:self_offset+32]=bytes(32);normalized[checksum:checksum+4]=bytes(4)
 assert hashlib.sha256(normalized).digest()==own_digest
 assert any(i.name==b'ReadFile' for d in q.DIRECTORY_ENTRY_IMPORT for i in d.imports)
 assert not any(e.rva in [0x9715,0x9785] for b in q.DIRECTORY_ENTRY_BASERELOC for e in b.entries)
 entries.append(dict(name='sfc.dll',size=len(result),sha256=hashlib.sha256(result).hexdigest(),normalized_sha256=own_digest.hex(),normalization=dict(embedded_digest_offset=self_offset,checksum_offset=checksum)))
 manifest=dict(source_sha256=hashlib.sha256(data).hexdigest(),output_sha256=hashlib.sha256(result).hexdigest(),source=str(source),image_base=base,policy_rva=rva,policy_size=len(code),sha_rva=sha_rva,sha_size=len(sha_code),k_rva=k_rva,table_rva=table_rva,apis=apis,entries=entries,private_call_sites=[0x9713,0x9783],scope='Private SFC exact-file compatibility whitelist; no Microsoft signature or global WinVerifyTrust override',guest_tested=False,read_only_guest=True)
 with (O/'sfc.dll').open('xb') as f:f.write(result)
 (O/'sfc-policy.asm').write_text(wrapper);(O/'sha256-386.asm').write_text(sha_assembly());(O/'sfc-policy.json').write_text(json.dumps(manifest,indent=2))
 print(json.dumps(manifest,indent=2))
if __name__=='__main__':build(int(next((x.split('=')[1] for x in sys.argv if x.startswith('--iteration=')),'18')))
