from pathlib import Path
import sys,struct,json,hashlib
R=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import capstone,pefile
ram=(Path(__file__).parent/'guest-ram.bin').read_bytes()
def read(v,n,pd=0x30000):
 out=b''
 while n:
  d=struct.unpack_from('<I',ram,pd+4*(v>>22))[0]
  assert d&1 and not d&128,(hex(v),'PDE',hex(d))
  t=struct.unpack_from('<I',ram,(d&~4095)+4*((v>>12)&1023))[0]
  assert t&1 or (t&0xc01)==0x800,(hex(v),'PTE',hex(t))
  k=min(n,4096-(v&4095));at=(t&~4095)+(v&4095)
  assert at+k<=len(ram)
  out+=ram[at:at+k];v+=k;n-=k
 return out
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
fault=0xfee24bad
result=dict(exception='0xc000001d',fault_eip=hex(fault))
try:
 b=read(fault-20,64)
 result['bytes_at_fault']=read(fault,16).hex()
 result['surrounding_instructions']=[dict(address=hex(i.address),bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str) for i in md.disasm(b,fault-20)]
except Exception as e:result['read_error']=str(e)
heads=[]
for base in range(fault&~4095,0xfe000000-1,-4096):
 try:
  if read(base,2)!=b'MZ':continue
  mz=read(base,0x200);lf=struct.unpack_from('<I',mz,0x3c)[0]
  if lf>0x1000 or read(base+lf,4)!=b'PE\0\0':continue
  hdr=read(base,0x1000);p=pefile.PE(data=hdr,fast_load=True)
  if base<=fault<base+p.OPTIONAL_HEADER.SizeOfImage:
   heads.append(dict(base=hex(base),rva=hex(fault-base),image_size=p.OPTIONAL_HEADER.SizeOfImage,timestamp=hex(p.FILE_HEADER.TimeDateStamp),checksum=hex(p.OPTIONAL_HEADER.CheckSum),preferred_base=hex(p.OPTIONAL_HEADER.ImageBase)))
 except Exception:continue
result['containing_pe_headers']=heads
try:
 kp=pefile.PE(str(R/'installer-v18/ntoskrnl.exe'),fast_load=False)
 exports={e.name.decode():e.address for e in kp.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
 kb=0x80400000;ptr=struct.unpack('<I',read(kb+exports['KeLoaderBlock'],4))[0]
 head=ptr if ptr else kb+(0x85bc0 if json.loads((R/'installer-v18/ntoskrnl.exe.manifest.json').read_text())['config']['hook']==0x69d09 else 0x815c0)
 result['loader_list']=dict(ke_loader_block=hex(ptr),head=hex(head),rows=[])
 at=struct.unpack('<I',read(head,4))[0];seen=set()
 while at!=head and at not in seen and len(seen)<512:
  seen.add(at)
  row=dict(entry=hex(at),base=hex(struct.unpack('<I',read(at+0x18,4))[0]),size=hex(struct.unpack('<I',read(at+0x20,4))[0]),checksum=hex(struct.unpack('<I',read(at+0x40,4))[0]))
  n=struct.unpack('<H',read(at+0x2c,2))[0];s=struct.unpack('<I',read(at+0x30,4))[0]
  if 0<n<256:row['name']=read(s,n).decode('utf-16le',errors='replace')
  if int(row['base'],16)<=fault<int(row['base'],16)+int(row['size'],16):row['contains_fault']=True
  result['loader_list']['rows'].append(row)
  at=struct.unpack('<I',read(at,4))[0]
 result['loader_list']['count']=len(seen)
except Exception as e:result['loader_list_error']=str(e)
for head in (0x804815c0,0x80485bc0):
 try:
  cur=struct.unpack('<I',read(head,4))[0];seen=set();rows=[]
  while cur!=head and cur not in seen and len(seen)<512:
   seen.add(cur)
   base=struct.unpack('<I',read(cur+0x18,4))[0];size=struct.unpack('<I',read(cur+0x20,4))[0]
   length=struct.unpack('<H',read(cur+0x2c,2))[0];nameptr=struct.unpack('<I',read(cur+0x30,4))[0]
   name=read(nameptr,length).decode('utf-16le',errors='replace') if 0<length<256 else '?'
   rows.append(dict(entry=hex(cur),base=hex(base),size=hex(size),checksum=hex(struct.unpack('<I',read(cur+0x40,4))[0]),name=name,contains_fault=base<=fault<base+size))
   cur=struct.unpack('<I',read(cur,4))[0]
  result.setdefault('runtime_lists',[]).append(dict(head=hex(head),count=len(rows),tcpip=[x for x in rows if x['name'].lower()=='tcpip.sys'],containing=[x for x in rows if x['contains_fault']]))
 except Exception as e:result.setdefault('runtime_lists',[]).append(dict(head=hex(head),error=str(e)))
(Path(__file__).parent/'address.json').write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps(result,indent=2))
