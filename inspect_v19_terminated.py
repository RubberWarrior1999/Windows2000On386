"""Read-only EPROCESS candidates left in a paused v19 RAM capture."""
from pathlib import Path
import json,sys,struct
root=Path(__file__).resolve().parent
label=sys.argv[1]
folder=root/'reports'/label
ram=(folder/'guest-ram.bin').read_bytes()
names=[b'winlogon.exe',b'lsass.exe',b'services.exe',b'csrss.exe',b'smss.exe']
def w(p): return struct.unpack_from('<I',ram,p)[0]
rows=[]
for name in names:
  off=0
  while True:
    pos=ram.find(name,off)
    if pos<0:break
    off=pos+1
    start=pos-0x1fc
    if start<0 or start+0x220>len(ram):continue
    if ram[start]!=3:continue
    row=dict(name=name.decode(),physical=hex(start),pid=w(start+0x9c),pd=hex(w(start+0x18)),peb=hex(w(start+0x1b0)),exit_status=hex(w(start+0x6c)),signal_state=w(start+4),active_flink=hex(w(start+0xa0)),active_blink=hex(w(start+0xa4)),thread_flink=hex(w(start+0x50)),thread_blink=hex(w(start+0x54)))
    rows.append(row)
report=dict(capture=label,read_only=True,candidates=rows)
# Resolve virtual aliases for the terminated process object while its page remains mapped.
target=0x105d000
aliases=[]
pd=0x30000
for di in range(1024):
  pde=w(pd+di*4)
  if not (pde&1):continue
  if pde&128:continue
  pt=pde&~4095
  if pt+4096>len(ram):continue
  for ti in range(1024):
    pte=w(pt+ti*4)
    if (pte&1 or (pte&0xc01)==0x800) and pte&~4095==target:
      aliases.append(hex((di<<22)|(ti<<12)|0x20))
report['winlogon_eprocess_virtual_aliases']=aliases
for process in rows:
  if process['name']!='winlogon.exe':continue
  pd=int(process['pd'],16);peb=int(process['peb'],16)
  if pd+4096>len(ram):continue
  pde=w(pd+4*(peb>>22))
  probe=dict(pde=hex(pde))
  if pde&1 and not pde&128:
    pt=pde&~4095
    if pt+4096<=len(ram):
      pte=w(pt+4*((peb>>12)&1023));probe['pte']=hex(pte)
      if pte&1 and (pte&~4095)+4096<=len(ram):
        phys=(pte&~4095)+(peb&4095)
        probe['peb_physical']=hex(phys)
        probe['loader']=hex(w(phys+0xc))
        probe['heap']=hex(w(phys+0x18))
  report['winlogon_peb_probe']=probe
# Search surviving exception records for an illegal-instruction code followed
# by a plausible fault address. Only addresses and offsets are reported.
needles=[0xc000001d,0xc000001e,0xc0000005]
exception_candidates=[]
for value in needles:
  pattern=struct.pack('<I',value);off=0
  while True:
    pos=ram.find(pattern,off)
    if pos<0:break
    off=pos+1
    if pos+16>len(ram):continue
    fault=w(pos+12)
    if (0x70000000<=fault<0x80000000) or (0x80400000<=fault<0x80800000) or fault>=0xfee00000:
      record=dict(physical=hex(pos),code=hex(value),address=hex(fault),flags=hex(w(pos+4)),next=hex(w(pos+8)),params=w(pos+16))
      if pos+28<=len(ram):record['first_params']=[hex(w(pos+20)),hex(w(pos+24))]
      exception_candidates.append(record)
report['exception_record_candidates']=exception_candidates[:200]
report['exception_record_candidate_count']=len(exception_candidates)
for process in rows:
  if process['name']!='winlogon.exe':continue
  pd=int(process['pd'],16)
  if pd+4096>len(ram):continue
  sought={int(row['physical'],16)&~4095 for row in exception_candidates}
  sought.add(0xd67e000)
  wanted={x:[] for x in sought}
  for di in range(768):
    pde=w(pd+di*4)
    if not (pde&1) or pde&128:continue
    pt=pde&~4095
    if pt+4096>len(ram):continue
    for ti in range(1024):
      pte=w(pt+ti*4)
      phys=pte&~4095
      if (pte&1 or (pte&0xc01)==0x800) and phys in wanted:
        wanted[phys].append(hex((di<<22)|(ti<<12)))
  report['winlogon_user_aliases']={hex(k):v for k,v in wanted.items() if v}
(folder/'terminated-processes.json').write_text(json.dumps(report,indent=2))
print(json.dumps(report,indent=2))
