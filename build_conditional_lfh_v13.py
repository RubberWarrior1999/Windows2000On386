"""Gate LSASS's opt-in LFH policy on Windows' detected hardware CX8 feature.

The shared feature byte is readable without CPUID on 386/486. Preserve the
registry opt-in and all original code when CX8 is present. No kernel changes.
"""
from pathlib import Path
import sys,json,hashlib,struct,subprocess,io,shutil
R=Path(__file__).resolve().parent;sys.path[:0]=[str(R.parent/'xp486-cpuid/tools/python'),str(R.parent/'nt4-386-audit/tools/python')]
import pefile,pycdlib
from keystone import Ks,KS_ARCH_X86,KS_MODE_32
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *
O=R/'installer-v13';O.mkdir(exist_ok=True)
sha=lambda b:hashlib.sha256(b).hexdigest()
raw=(R/'reports/lsass-lfh-selection/lsasrv.dll').read_bytes()
assert sha(raw)=='497931847406605c12f3df1e0a7fc8497a8d0ca222bcd2d1586dec51d7237f19'
p=pefile.PE(data=raw);base=p.OPTIONAL_HEADER.ImageBase;site=0x359c3;resume=site+7
assert p.get_data(site,7).hex()=='830d282e5b7820'
text=p.sections[0];cave=0x6e560
assert text.VirtualAddress+text.Misc_VirtualSize<=cave<text.VirtualAddress+text.SizeOfRawData
asm=f'pushfd; cmp byte ptr [0x7ffe0276],0; je absent; popfd; push eax; call anchor; anchor: pop eax; lea eax,[eax+DELTA]; or dword ptr [eax],0x20; pop eax; jmp {resume}; absent: popfd; jmp {resume}'
k=Ks(KS_ARCH_X86,KS_MODE_32)
trial=bytes(k.asm(asm.replace('DELTA','0x11111111'),addr=cave)[0]);md=Cs(CS_ARCH_X86,CS_MODE_32)
anchor=next(i.address+i.size for i in md.disasm(trial,cave) if i.mnemonic=='call')
code=bytes(k.asm(asm.replace('DELTA',hex(0x72e28-anchor)),addr=cave)[0])
assert cave+len(code)<=text.VirtualAddress+text.SizeOfRawData
assert p.get_data(cave,len(code))==bytes(len(code))
assert not any(cave<=e.rva<cave+len(code) for b in p.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type)
rel=next(e for b in p.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.rva==site+2 and e.type==3)
patched=bytearray(raw);hook=bytes(k.asm(f'jmp {cave}',addr=site)[0])+b'\x90\x90';assert len(hook)==7
patched[p.get_offset_from_rva(site):p.get_offset_from_rva(site)+7]=hook
patched[p.get_offset_from_rva(cave):p.get_offset_from_rva(cave)+len(code)]=code
# Remove only the relocation belonging to the displaced absolute operand.
# Thunk uses call/pop + LEA for module data, and no image-absolute operands.
struct.pack_into('<H',patched,rel.struct.get_file_offset(),0)
struct.pack_into('<I',patched,text.get_field_absolute_offset('Misc_VirtualSize'),cave+len(code)-text.VirtualAddress)
q=pefile.PE(data=bytes(patched));struct.pack_into('<I',patched,q.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),q.generate_checksum())
q=pefile.PE(data=bytes(patched));assert q.verify_checksum() and len(patched)==len(raw)
allowed=[(p.get_offset_from_rva(site),7),(p.get_offset_from_rva(cave),len(code)),(rel.struct.get_file_offset(),2),(text.get_field_absolute_offset('Misc_VirtualSize'),4),(q.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),4)]
assert all(any(a<=n<a+s for a,s in allowed) for n,(x,y) in enumerate(zip(raw,patched)) if x!=y)
assert all(i.mnemonic not in ['cpuid','cmpxchg8b','bswap','xadd','cmpxchg'] for i in md.disasm(code,cave))
tests=[]
for newbase in [base,0x60000000,0x79000000]:
 for enabled in [False,True]:
  b=bytes(patched) if enabled else raw;pe=pefile.PE(data=b);pe.relocate_image(newbase);payload=pe.get_memory_mapped_image();delta=newbase-base
  for flags in [2,0x202,0x246,0x8d7]:
   for registry in [None,0,1]:
    for cx8 in [0,1]:
     u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
     u.mem_map(newbase,(len(payload)+4095)&~4095);u.mem_write(newbase,payload)
     for a,size in [(0,4096),(0x30000000,0x10000),(0x31000000,0x4000),(0x32000000,4096),(0x7ffe0000,4096)]:u.mem_map(a,size)
     put=lambda a,v:u.mem_write(a,struct.pack('<I',v));get=lambda a:struct.unpack('<I',u.mem_read(a,4))[0]
     put(0x18,0x31000000);put(0x31000030,0x31001000);put(0x31001018,0x31002000);u.mem_write(0x7ffe0276,bytes([cx8]))
     put(newbase+0x72e28,2);put(newbase+0x1314,0x32000010);put(newbase+0x122c,0x32000020)
     ebp=0x30008000;put(ebp-0xc,4);put(ebp-4,0);put(ebp-8,0x1234)
     initial={UC_X86_REG_EBP:ebp,UC_X86_REG_ESP:ebp-0x100,UC_X86_REG_ESI:0x32000000,UC_X86_REG_EDI:0,UC_X86_REG_EBX:0,UC_X86_REG_EFLAGS:flags}
     for reg,v in initial.items():u.reg_write(reg,v)
     calls=[]
     def ret(v,n):
      sp=u.reg_read(UC_X86_REG_ESP);ip=get(sp);u.reg_write(UC_X86_REG_EAX,v);u.reg_write(UC_X86_REG_ESP,sp+4+n);u.reg_write(UC_X86_REG_EIP,ip)
     def hookcb(uc,a,size,data):
      sp=uc.reg_read(UC_X86_REG_ESP)
      if a==0x32000000:
       assert get(sp+4)==0x1234 and get(sp+8)==newbase+0x5c50
       if registry is not None:put(get(sp+20),registry);put(get(sp+24),4)
       ret(2 if registry is None else 0,24)
      elif a==0x32000010:ret(0x7c570000,4)
      elif a==0x32000020:ret(0x32000030,8)
      elif a==0x32000030:
       assert [get(sp+4),get(sp+8),get(get(sp+12)),get(sp+16)]==[0x31002000,0,2,4]
       calls.append(True);ret(1,16)
     u.hook_add(UC_HOOK_CODE,hookcb)
     u.emu_start(newbase+0x359a3,newbase+0x359ca,count=100);assert u.reg_read(UC_X86_REG_EIP)==newbase+0x359ca
     u.emu_start(newbase+0x12ce4,newbase+0x12d26,count=100);assert u.reg_read(UC_X86_REG_EIP)==newbase+0x12d26
     expected=registry==1 and (not enabled or cx8==1);assert bool(calls)==expected
     for reg in [UC_X86_REG_EBP,UC_X86_REG_ESP,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBX]:assert u.reg_read(reg)==initial[reg]
     tests.append({'patched':enabled,'base':hex(newbase),'flags':flags,'registry':registry,'hardware_cx8':cx8,'lfh_requested':bool(calls),'passed':True})
(O/'lsasrv.dll').write_bytes(patched)
report={'original_sha256':sha(raw),'patched_sha256':sha(patched),'hook_rva':hex(site),'thunk_rva':hex(cave),'thunk_bytes':code.hex(),'thunk_asm':asm.replace('DELTA',hex(0x72e28-anchor)),'removed_relocation_rva':hex(site+2),'same_file_length':True,'cpuid_instruction_used':False,'policy':'Registry opt-in AND SharedUserData.ProcessorFeatures[PF_COMPARE_EXCHANGE_DOUBLE]','test_cases':len(tests),'tests':tests,'test_scope':'Original and patched LSASRV policy instructions and call arguments; mocked external APIs; three image bases and four flag states. No full Pentium/486 installation claimed.'}
(O/'lfh-policy.json').write_text(json.dumps(report,indent=2)+'\n')
ddf='\n'.join(['.OPTION EXPLICIT','.Set Cabinet=on','.Set Compress=on','.Set CompressionType=LZX','.Set CompressionMemory=21','.Set CabinetNameTemplate=lsasrv.dl_',f'.Set DiskDirectoryTemplate="{O}"',f'.Set RptFileName="{O}/makecab.rpt"',f'.Set InfFileName="{O}/makecab.inf"',f'"{O}/lsasrv.dll" lsasrv.dll',''])
(O/'lsasrv.ddf').write_text(ddf);subprocess.run(['makecab.exe','/F',str(O/'lsasrv.ddf')],check=True,stdout=subprocess.DEVNULL)
roundtrip=O/'roundtrip';roundtrip.mkdir(exist_ok=True);subprocess.run(['expand.exe','-r',str(O/'lsasrv.dl_'),str(roundtrip)],check=True,capture_output=True);assert (roundtrip/'lsasrv.dll').read_bytes()==patched
print(json.dumps({k:v for k,v in report.items() if k!='tests'},indent=2))
