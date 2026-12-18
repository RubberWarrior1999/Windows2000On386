"""Summarize observed progress without changing the emulator or guest."""
from pathlib import Path
import struct,json
R=Path(__file__).resolve().parent;records=[]
for label in ['v10-wait-oct08-a','v10-wait-oct08-b']:
 out=R/'reports'/label;ram=(out/'guest-ram.bin').read_bytes();cap=json.loads((out/'capture.json').read_text())
 pd=0x18ab000;u=lambda a:struct.unpack_from('<I',ram,a)[0]
 def read(v,n):
  data=b''
  while n:
   d=u(pd+(v>>22)*4);assert d&1 and not d&128
   t=u((d&0xfffff000)+((v>>12)&1023)*4);assert t&1
   k=min(n,4096-(v&4095));a=(t&0xfffff000)+(v&4095);assert a+k<=len(ram)
   data+=ram[a:a+k];v+=k;n-=k
  return data
 table=read(0x6d2b8,0x42c)
 path=table[0x14:0x21c].decode('utf-16le',errors='replace').split('\0')[0]
 records.append(dict(capture=label,utc=cap['utc'],catalog_table_entries=struct.unpack_from('<I',table,12)[0],temporary_catalog_path=path))
mon=json.loads((R/'reports/v10-wait-oct08-monitor/monitor.json').read_text())
first=mon['events'][0]['stats'];last=mon['stats'];delta={k:last[k]-first[k] for k in ['ud_count','xadd','cmpxchg','bswap','invlpg','native_page_fault','native_fallback']}
result=dict(observations=records,monitor_seconds=mon['seconds'],counter_deltas=delta,bugcheck=mon['bugcheck_data'],conclusion='Observed forward progress in WINTRUST catalog processing; no new native #UD/#PF fallbacks or bugcheck during sample. Not a frozen CPU. Completion time unknown.',setup_error='DTCSETUP.CAT: 0x800b0110, certificate not valid for requested usage; log entry observed, not proven to block installation.',limits='Live snapshots are not atomic. Two catalog table observations are not overall installation percentage. No performance extrapolation.',vm_modified=False)
(R/'reports/iteration10-gui-wait-oct08.json').write_text(json.dumps(result,indent=2));print(json.dumps(result,indent=2))
