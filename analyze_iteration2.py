"""Offline v2 RAM diagnostics. No interaction with the running emulator."""
from pathlib import Path
import sys,struct,json,hashlib
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pefile,capstone
label=sys.argv[1];D=R/'reports'/label
ram=(D/'guest-ram.bin').read_bytes();capture=json.loads((D/'capture.json').read_text())
source=(R/'installer-v2/ntkrnlmp.exe').read_bytes()
assert hashlib.sha256(source).hexdigest()=='57333f53e7afd5e3ad42d9318d5f4d57c05840b49571e6a8baef128a814731c4'
pe=pefile.PE(data=source);md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.skipdata=True
u=lambda p:struct.unpack_from('<I',ram,p)[0]
def phys(v,pd=0x30000):
 if not 0<=pd+4*(v>>22)<len(ram)-4:return None
 d=u(pd+4*(v>>22))
 if not d&1 or (d&0xfffff000)>=len(ram):return None
 t=u((d&0xfffff000)+4*((v>>12)&1023))
 return (t&0xfffff000)+(v&4095) if t&1 and (t&0xfffff000)<len(ram) else None
def read(v,n,pd=0x30000):
 b=b''
 while n:
  p=phys(v,pd)
  if p is None:break
  k=min(n,4096-(v&4095));b+=ram[p:p+k];v+=k;n-=k
 return b
def hits(pattern):
 pos=[];at=0
 while True:
  at=ram.find(pattern,at)
  if at<0:return pos
  pos.append(at);at+=1
gate=pe.get_data(0x15742a,21)
result={'capture':label,'stable_ram':capture['stable_two_reads'],
 'pc_counts':{},'patched_gate_physical_hits':[hex(x) for x in hits(gate)],
 'original_gate_physical_hits':[hex(x) for x in hits(bytes.fromhex('807e1803750f53535368860300006a5de8974dedff'))],
 'old_rejection_stack_physical_hits':[hex(x) for x in hits(struct.pack('<III',0x8055743f,0x5d,0x386))]}
from collections import Counter
result['pc_counts']=dict(Counter(x['pc'] for x in capture['samples']))
regs=capture['samples'][-1];pc=int(regs['pc'],16);esp=int(regs['registers']['esp'],16)
print(json.dumps(result,indent=2));print('Final registers',json.dumps(regs))
if int(regs['fs_base'],16)!=0xffdff000 or int(regs['cs_base'],16)!=0:
 print('Loader/firmware still running; kernel exception analysis deferred.')
 (D/'analysis-summary.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
 sys.exit(0)
for v,n in [(pc-32,96),(esp,256),(0x8055742a,21),(0xffdff120,0x40),(0x804782dc,4)]:
 print('memory',hex(v),'physical',None if phys(v) is None else hex(phys(v)),read(v,n).hex())
 if v==pc-32:
  for x in md.disasm(read(v,n),v):print(hex(x.address),x.bytes.hex(),x.mnemonic,x.op_str)
if '--stack' in sys.argv:
 for v in range(esp,esp+0x600,4):
  b=read(v,4)
  if len(b)==4:print(hex(v),hex(struct.unpack('<I',b)[0]))
if '--words' in sys.argv:
 for a in sys.argv[sys.argv.index('--words')+1:]:
  v=int(a,0)
  print('Word window',hex(v))
  for x in range(v,v+0x180,4):
   b=read(x,4)
   if len(b)==4:print(hex(x),hex(struct.unpack('<I',b)[0]))
if '--source' in sys.argv:
 for a in sys.argv[sys.argv.index('--source')+1:]:
  rva=int(a,0);print('Source RVA',hex(rva))
  for x in md.disasm(pe.get_data(rva,160),0x80400000+rva):print(hex(x.address),x.bytes.hex(),x.mnemonic,x.op_str)
(D/'analysis-summary.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
