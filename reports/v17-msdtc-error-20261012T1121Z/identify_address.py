from pathlib import Path
import sys,struct,json,hashlib
R=Path(__file__).resolve().parents[2]
O=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'nt4-386-audit'),str(R.parent/'xp486-cpuid/tools/python')]
import pefile,capstone
from inspect_installed_boot import FAT16
ram=(O/'guest-ram.bin').read_bytes()
def u(a):return struct.unpack_from('<I',ram,a)[0]
def read(pd,v,n):
 b=b''
 while n:
  d=u(pd+4*(v>>22));assert d&1 and not d&128
  t=u((d&0xfffff000)+4*((v>>12)&1023));assert t&1
  k=min(n,4096-(v&4095));b+=ram[(t&0xfffff000)+(v&4095):(t&0xfffff000)+(v&4095)+k];v+=k;n-=k
 return b
def uv(pd,v):return int.from_bytes(read(pd,v,4),'little')
pd=0x13da000;ep=0xff031b20;address=0x6de8cb45
peb=uv(0x30000,ep+0x1b0);ldr=uv(pd,peb+12);head=ldr+12;at=uv(pd,head);loaded=[]
for _ in range(200):
 if at==head:break
 b=read(pd,at,0x34);base=int.from_bytes(b[0x18:0x1c],'little');size=int.from_bytes(b[0x20:0x24],'little');length=int.from_bytes(b[0x2c:0x2e],'little');buf=int.from_bytes(b[0x30:0x34],'little');assert length<1000
 loaded.append(dict(name=read(pd,buf,length).decode('utf-16le'),base=base,size=size));at=int.from_bytes(b[:4],'little')
owner=next(m for m in loaded if m['base']<=address<m['base']+m['size'])
fs=FAT16(R/'vm/windows2000-386-v17/windows2000-v17-2gb.img')
try:
 path=next(k for k in fs.files if k.upper().endswith('/'+owner['name'].upper()))
 data=fs.content(path)
finally:fs.close()
q=pefile.PE(data=data);rva=address-owner['base'];raw=q.get_data(rva,32);live=read(pd,address,32)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
inst=[dict(address=hex(i.address),bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str) for i in md.disasm(live,address)]
report=dict(address=hex(address),process='msdtc.exe',guest_pid=536,page_directory=hex(pd),peb=hex(peb),loaded_modules=loaded,owner=owner,rva=hex(rva),file_path=path,sha256=hashlib.sha256(data).hexdigest(),pe_image_base=hex(q.OPTIONAL_HEADER.ImageBase),size_of_image=q.OPTIONAL_HEADER.SizeOfImage,checksum=hex(q.OPTIONAL_HEADER.CheckSum),live_bytes=live.hex(),disk_bytes=raw.hex(),exact_bytes_match=live==raw,instructions=inst,read_only=True,live_nonatomic=True)
(O/owner['name']).write_bytes(data)
(O/'address-identification.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps({k:v for k,v in report.items() if k!='loaded_modules'},indent=2))
