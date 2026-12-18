"""Compare all physical directory candidates to expose stale loader roots offline."""
import gzip,json,struct
from pathlib import Path
from run_original_boot_v66 import active_system
from storage_budget_v66 import OUT

def main():
 case=OUT/'original-boot/run02';p=sorted(case.glob('diagnostic-*.json'))[-1];d=json.loads(p.read_text());ram=gzip.decompress(Path(d['RAM_archive']).read_bytes());u=lambda a:struct.unpack_from('<I',ram,a)[0];rows=[]
 for root in range(0,len(ram),4096):
  pd=u(root+0x804)
  if not pd&1:continue
  if pd&128:at=(pd&0xffc00000)
  else:
   ptbase=pd&~4095
   if ptbase+4>len(ram):continue
   pt=u(ptbase)
   if not pt&1:continue
   at=pt&~4095
  if ram[at:at+2]!=b'MZ':continue
  try:rows.append(active_system(ram,root))
  except (AssertionError,ValueError,struct.error):pass
 result=dict(candidates=rows,legacy_root='0x30000',captured_RAM_SHA256=d['RAM_SHA256']);(case/'all-physical-directory-audit.json').write_text(json.dumps(result,indent=2));print([(r['CR3'],[p['name'] for p in r['processes']]) for r in rows])
if __name__=='__main__':main()
