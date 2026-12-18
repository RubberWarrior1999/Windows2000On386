"""Adapt NT4's user COW policy to the verified W2K MmAccessFault call ABI."""
import struct
from keystone import Ks,KS_ARCH_X86,KS_MODE_32
CALLS={'ntoskrnl.exe':(0x67ce6,0x495de),'ntkrnlmp.exe':(0x6b09a,0x4bfc0)}
def append_wrapper(p,name,rva,code):
 site,native=CALLS[name];original=p.get_data(site,5)
 assert original==b'\xe8'+struct.pack('<i',native-site-5)
 # The trap supplies StoreInstruction, VA, PreviousMode and TrapInformation.
 assert p.get_data(site-11,11)==bytes.fromhex('8b456483e002d1e8890424')
 ex={s.name.decode():s.address for s in p.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
 result=bytearray(code);result.extend(b'\x90'*((-len(result))%16));start=rva+len(result)
 asm=f'''push ebp; mov ebp,esp;
 push dword ptr [ebp+20]; push dword ptr [ebp+16]; push dword ptr [ebp+12]; push dword ptr [ebp+8]; call {native};
 push ebx; push ecx; push edx;
 call anchor; anchor: pop ebx; sub ebx,anchor;
 cmp byte ptr fs:[0x138],3; jne done;
 cmp byte ptr [ebx+{ex['KeNumberProcessors']}],1; jne done;
 test eax,eax; js done;
 mov ecx,[ebp+12]; cmp ecx,0x10000; jb done;
 cmp ecx,[ebx+{ex['MmUserProbeAddress']}]; jae done;
 mov edx,ecx; shr edx,22; mov edx,[edx*4+0xc0300000];
 and edx,0x87; cmp edx,7; jne done;
 shr ecx,10; and ecx,0x003ffffc; mov edx,[ecx+0xc0000000];
 mov ecx,edx; and edx,0x607; cmp edx,0x205; jne done;
 and ecx,0xfffff000; cmp ecx,0x2000000; jae done;
 cmp ecx,0xa0000; jb ram; cmp ecx,0x100000; jb done; ram:
 push dword ptr [ebp+20]; push dword ptr [ebp+16]; push dword ptr [ebp+12]; push 1; call {native};
 done: pop edx; pop ecx; pop ebx; mov esp,ebp; pop ebp; ret 16'''
 wrapper=bytes(Ks(KS_ARCH_X86,KS_MODE_32).asm(asm,addr=start)[0]);result.extend(wrapper)
 return bytes(result),dict(cow_wrapper_rva=start,cow_wrapper_size=len(wrapper),cow_native_mm_rva=native,cow_pf_call_rva=site,cow_original_call=original.hex(),cow_policy='One family-3 CPU: after a successful native fault, privately resolve present user COW RAM through native MmAccessFault. No PTE edits; preserve original arguments and propagate second-call failures.',cow_wrapper_asm=asm)
