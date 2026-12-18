"""Identify the first unsupported formatter opcode from saved guest evidence."""
from pathlib import Path
import sys,struct,json,io,subprocess
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pycdlib,pefile,capstone
ram=(R/'reports/v4-2gb-watch-14112/guest-ram.bin').read_bytes()
man=json.loads((R/'installer-v4/ntkrnlmp.exe.manifest.json').read_text())
frame=ram[0x400000+man['stats_rva']+64:0x400000+man['stats_rva']+192]
regs={hex(k):hex(struct.unpack_from('<I',frame,k)[0]) for k in [0x3c,0x40,0x44,0x54,0x58,0x5c,0x60,0x64,0x68,0x6c,0x70,0x74]}
print('FIRST SAVED TRAP',regs)
cd=pycdlib.PyCdlib();cd.open(str(R.parent/'Windows 2000 (SP4).iso'))
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
findings=[]
for name in ['AUTOCHK.EXE','AUTOFMT.EXE','UNTFS.DL_','UFAT.DL_','ULIB.DL_','FMIFS.DL_']:
 target=R/'source'/name.lower()
 try:cd.get_file_from_iso(local_path=str(target),iso_path='/I386/'+name)
 except Exception as e:print(name,type(e).__name__);continue
 if target.read_bytes()[:4] in [b'MSCF',b'SZDD']:
  subprocess.run(['C:/Windows/System32/expand.exe','-r',str(target),str(R/'expanded')],check=True,stdout=subprocess.DEVNULL)
  f=R/'expanded'/(name.lower()[:-1]+'l')
 else:
  f=R/'expanded'/name.lower();f.write_bytes(target.read_bytes())
 p=pefile.PE(str(f));base=p.OPTIONAL_HEADER.ImageBase
 print(f.name,hex(base),hex(p.OPTIONAL_HEADER.SizeOfImage))
 if base<=0x100961d<base+p.OPTIONAL_HEADER.SizeOfImage:
  inst=list(md.disasm(p.get_data(0x100961d-base,24),0x100961d))
  row=dict(name=f.name,base=base,rva=0x100961d-base,bytes=p.get_data(0x100961d-base,16).hex(),instructions=[dict(address=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str) for i in inst])
  findings.append(row);print(json.dumps(row))
cd.close()
matches=[]
for pd in range(0,len(ram),4096):
 d=struct.unpack_from('<I',ram,pd+4*4)[0]
 if d&1==0 or d&0x80 or (d&0xfffff000)+4096>len(ram):continue
 t=struct.unpack_from('<I',ram,(d&0xfffff000)+9*4)[0]
 if t&1==0 or (t&0xfffff000)+4096>len(ram):continue
 at=(t&0xfffff000)+0x61d
 for row in findings:
  if ram[at:at+16].hex()==row['bytes']:matches.append(dict(page_directory=hex(pd),physical=hex(at),name=row['name']))
print('GUEST EXACT OPCODE MATCHES',matches)
(R/'reports/iteration4-format-fault.json').write_text(json.dumps(dict(trap=regs,candidates=findings,guest_matches=matches),indent=2))
