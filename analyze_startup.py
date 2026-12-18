"""Offline examination of the saved guest RAM; does not modify the VM."""
from pathlib import Path
import sys,struct,json
R=Path(__file__).resolve().parent
sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pefile,capstone
ram=(R/'reports/start-live-20261007/guest-ram.bin').read_bytes()
pe=pefile.PE(str(R/'expanded/ntkrnlmp.exe'))
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.skipdata=True
base=0x80400000
u=lambda p:struct.unpack_from('<I',ram,p)[0]
def physical(v):
 d=u(0x30000+4*(v>>22))
 if not d&1:return None
 t=u((d&0xfffff000)+4*((v>>12)&1023))
 return (t&0xfffff000)+(v&4095) if t&1 else None
def read(v,n):
 out=b''
 while n:
  p=physical(v)
  if p is None:break
  k=min(n,4096-(v&4095));out+=ram[p:p+k];v+=k;n-=k
 return out
def dis(rva,n=160):
 print('\nRVA',hex(rva))
 for x in md.disasm(pe.get_data(rva,n),base+rva):print(hex(x.address),x.bytes.hex(),x.mnemonic,x.op_str)
if '--report' in sys.argv:
 import hashlib,datetime
 capture=json.loads((R/'reports/start-live-20261007/capture.json').read_text())
 confirmation=json.loads((R/'reports/start-confirm-20261007/capture.json').read_text())
 gate=pe.get_data(0x15742a,21)
 assert gate.hex()=='807e1803750f53535368860300006a5de8974dedff'
 assert read(0x8055742a,21)==gate
 assert read(0xffdff138,1)==b'\x03'
 call=struct.unpack('<6I',read(0x80475ed4,24))
 assert call==(0x8055743f,0x5d,0x386,0,0,0)
 assert capture['sha256']==confirmation['sha256']
 assert all(x['pc']=='0x8046afe0' for c in [capture,confirmation] for x in c['samples'])
 result={'utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
 'screen_observed':'Setup is starting Windows 2000',
 'source_kernel':'expanded/ntkrnlmp.exe',
 'source_sha256':hashlib.sha256((R/'expanded/ntkrnlmp.exe').read_bytes()).hexdigest(),
 'loaded_base':'0x80400000','page_directory_physical':'0x30000',
 'prcb_cpu_type_address':'0xffdff138','prcb_cpu_type':3,
 'gate_rva':'0x15742a','branch_rva':'0x15742e',
 'branch_file_offset':hex(pe.get_offset_from_rva(0x15742e)),
 'branch_original_bytes':'75 0f','branch_candidate_next_iteration':'eb 0f',
 'gate_live_bytes':gate.hex(),'bugcheck_call_return_address':'0x8055743f',
 'bugcheck_stack_address':'0x80475ed4','bugcheck_stack_words':[hex(x) for x in call],
 'bugcheck_code':'0x5d','bugcheck_parameter1':'0x386',
 'final_pc':'0x8046afe0','final_esp':'0x8046afe0','final_byte':read(0x8046afe0,1).hex(),
 'final_instruction':'HLT decoded from overwritten kernel/stack memory',
 'same_ram_across_captures':True,'ram_sha256':capture['sha256'],
 'capture_separation_seconds':confirmation['samples'][0]['monotonic']-capture['samples'][0]['monotonic'],
 'samples_total':48,'process_memory_read_only':True,
 'limitations':['No execution trace: intermediate exception order reconstructed from RAM, not individually observed.',
 'CR4 save instruction at RVA 0x32a07 appears repeatedly in fault frames; secondary mechanism needs earlier trace.',
 'No new ISO or kernel patch applied during this diagnosis.']}
 (R/'reports/startup-diagnosis.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
 print(json.dumps(result,indent=2))
elif '--evidence' in sys.argv:
 for a,n in [(0x8055742a,21),(0x80432a07,3),(0x804782dc,4),(0xffdff138,4),(0x8046afe0,32)]:
  print('memory',hex(a),'physical',hex(physical(a)),read(a,n).hex())
 patterns=[struct.pack('<III',0x8055743f,0x5d,0x386),struct.pack('<II',0x5d,0x386),struct.pack('<I',0x8055743f),struct.pack('<I',0x80432a07)]
 for pattern in patterns:
  hits=[];at=0
  while True:
   at=ram.find(pattern,at)
   if at<0:break
   hits.append(at);at+=1
  print('pattern',pattern.hex(),'count',len(hits),'first_hits',[hex(x) for x in hits[:12]])
  for at in hits[:12]:print('context',hex(at),ram[max(0,at-32):at+64].hex())
elif '--gates' in sys.argv:
 for s in pe.sections:
  if not s.Characteristics&0x20000000:continue
  b=s.get_data()
  for i in range(len(b)-5):
   if b[i:i+2]==b'\x6a\x5d' or b[i:i+5]==b'\x68\x5d\x00\x00\x00':
    r=s.VirtualAddress+i
    dis(r-48,128)
elif '--stack' in sys.argv:
 for v in range(0x80469e00,0x8046b0b8,4):
  b=read(v,4)
  if len(b)==4:print(hex(v),hex(struct.unpack('<I',b)[0]))
elif '--prcb' in sys.argv:
 p=read(0xffdff020,4);print('KPCR Prcb',p.hex())
 ptr=struct.unpack('<I',p)[0]
 for v in range(ptr,ptr+0x120,4):print(hex(v),read(v,4).hex())
else:
 for a in [0x6b030,0x6b200,0x6d129,0x329b0]:dis(a,220)
