"""Exact W2K diagnostic CR4 reads: zero only on family 3, preserve flags."""
from keystone import Ks,KS_ARCH_X86,KS_MODE_32
SITES={
 'ntoskrnl.exe':[(0x21668,'0f20e08945fc','mov [ebp-4],eax','dump_header_pae_query'),
                  (0x30b8f,'0f20e08982d8020000','mov [edx+0x2d8],eax','save_processor_control_state')],
 'ntkrnlmp.exe':[(0x2289e,'0f20e08945fc','mov [ebp-4],eax','dump_header_pae_query'),
                  (0x32a07,'0f20e08982d8020000','mov [edx+0x2d8],eax','save_processor_control_state')]}

def append_thunks(p,name,rva,code):
 result=bytearray(code);patches=[]
 for site,original,store,role in SITES[name]:
  original=bytes.fromhex(original);assert p.get_data(site,len(original))==original
  assert all(not(site<=e.rva<site+len(original)) for b in p.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type)
  result.extend(b'\x90'*((-len(result))%16));start=rva+len(result)
  # MOV CR4 does not alter flags. Preserve all flags across CPU detection;
  # MOV EAX,0 likewise preserves them. No #UD recursion on the 386 path.
  asm=f'pushfd; cmp byte ptr fs:[0x138],3; jne native; mov eax,0; jmp done; native: mov eax,cr4; done: popfd; {store}; jmp {site+len(original)}'
  thunk=bytes(Ks(KS_ARCH_X86,KS_MODE_32).asm(asm,addr=start)[0]);result.extend(thunk)
  patches.append(dict(site_rva=site,original_bytes=original.hex(),thunk_rva=start,thunk_bytes=thunk.hex(),resume_rva=site+len(original),role=role,zero_only_family=3))
 return bytes(result),patches
