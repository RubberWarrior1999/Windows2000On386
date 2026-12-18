"""Locate exact old CPU-state references without assuming v7 layouts."""
import json,re,struct
from run_original_boot_v66 import HistoricalReader
from storage_budget_v66 import OUT
from portable_arithmetic_proofs_v56 import dependency

def main():
 r=HistoricalReader();p=r.pe;data=r.exe.read_bytes();target=r.preferred+0x419d0c0;slots=[]
 for m in re.finditer(re.escape(struct.pack('<Q',target)),data):
  try:slots.append(p.get_rva_from_offset(m.start()))
  except Exception:pass
 cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);rows=[]
 for sec in p.sections:
  if not sec.Characteristics&0x20000000:continue
  raw=sec.get_data()
  for m in re.finditer(rb'[\x48\x4c]\x8b[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]',raw):
   at=m.start();rva=sec.VirtualAddress+at;slot=rva+7+struct.unpack_from('<i',raw,at+3)[0]
   if slot not in slots:continue
   block=raw[at:at+320];ins=list(md.disasm(block,r.preferred+rva))
   special=[i for i in ins if i.mnemonic in ('test','sub','shl','mov') and ('0x1' in i.op_str or ', 1' in i.op_str)]
   rows.append(dict(RVA=rva,slot=slot,instructions=[f'{i.address-r.preferred:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in ins],interesting=[i.op_str for i in special]))
 out=OUT/'original-boot/historical-cpu-references.json';out.write_text(json.dumps(dict(preferred=r.preferred,CPU_state_RVA=0x419d0c0,slots=slots,symbol_count=len(r.symbols),references=rows),indent=2));print('CPU_REFERENCES',len(rows),'slots',slots,'symbols',len(r.symbols))
 for x in rows:
  text='\n'.join(x['instructions'])
  if ('sub dword ptr' in text and '0x44], 1' in text) or ('shl edx, 4' in text):print(text[:4000])
if __name__=='__main__':main()
