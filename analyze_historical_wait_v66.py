"""Offline thread-stack hints from the retained coherent diagnostic; no VM writes."""
import gzip,json,struct,sys
from pathlib import Path
from perf_storage_objects_v59 import Memory
from storage_budget_v66 import OUT
from portable_arithmetic_proofs_v56 import dependency
from perf_storage_v59 import R

def main():
 case=OUT/'original-boot/run02';p=sorted(case.glob('diagnostic-*.json'))[-1];d=json.loads(p.read_text());ram=gzip.decompress(Path(d['RAM_archive']).read_bytes());m=Memory(ram,int(d['system']['CR3'],16));modules=d['modules'];ep=int(d['system']['processes'][0]['eprocess'],16);head=ep+0x50;entry=m.d(head);threads=[]
 while entry!=head:
  t=entry-0x1a4;assert len(threads)<128 and m.read(t,1)==b'\x06' and m.d(t+0x44)==ep and m.d(m.d(entry)+4)==entry
  top=m.d(t+0x18);sp=m.d(t+0x28);row=dict(thread=hex(t),state=m.read(t+0x2d,1)[0],stack_top=hex(top),kernel_stack=hex(sp));words=[]
  if 0<top-sp<=0x10000:
   raw=m.read(sp,min((top-sp)//4*4,4096));words=list(struct.unpack('<'+'I'*(len(raw)//4),raw));row['stack_words']=[hex(x) for x in words];row['module_hints']=[dict(offset=4*i,value=hex(v),module=mod['name'],RVA=hex(v-mod['base'])) for i,v in enumerate(words) for mod in modules if mod['base']<=v<mod['base']+mod['size']]
  threads.append(row);entry=m.d(entry)
 cpu=bytes.fromhex(d['CPU_prefix']);sp=struct.unpack_from('<I',cpu,16)[0];raw=m.read(sp,min(1024,0x4000-(sp&0x3fff)));words=list(struct.unpack('<'+'I'*(len(raw)//4),raw));active=dict(ESP=hex(sp),module_hints=[dict(offset=4*i,value=hex(v),module=mod['name'],RVA=hex(v-mod['base'])) for i,v in enumerate(words) for mod in modules if mod['base']<=v<mod['base']+mod['size']])
 result=dict(threads=threads,active_stack_hints=active,scope='Raw stack hints, not a certified unwind');(case/'offline-thread-wait.json').write_text(json.dumps(result,indent=2));print(json.dumps(result,indent=2))
if __name__=='__main__':main()
