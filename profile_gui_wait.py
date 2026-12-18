"""Read-only, randomized wall-time sampling of the running 386 guest.

No injection, patching, pausing, disk writes, or changes to emulator settings.
This is an observational profile, not a causal A/B benchmark.
"""
from pathlib import Path
import sys,json,struct,time,random,ctypes as C,collections,datetime,hashlib
R=Path(__file__).resolve().parent;sys.path.insert(0,str(R.parent/'xp486-cpuid'))
import probe_guest_memory as p
pid=int(sys.argv[1]);duration=int(sys.argv[2]);label=sys.argv[3]
assert label.replace('-','').isalnum() and 10<=duration<=300
out=R/'reports'/label;out.mkdir(exist_ok=False)
cap=json.loads((R/'reports/v10-wait-oct08-a/capture.json').read_text())
diag=json.loads((R/'reports/v10-wait-oct08-a/gui-diagnosis.json').read_text())
modules=next(x['loaded'] for x in diag['address_spaces'] if x['pd']=='0x18ab000')
man=json.loads((R/'installer-v10/ntoskrnl.exe.manifest.json').read_text())
ram=int(cap['guest_ram_host_base'],16);module=int(cap['module_host_base'],16);base=0x80400000
ranges=[(base+man['shim_rva'],base+man['shim_rva']+man['shim_size'],'shim'),(base+man['cow_wrapper_rva'],base+man['cow_wrapper_rva']+man['cow_wrapper_size'],'cow')]
for x in man['diagnostic_cr4_patches']:ranges.append((base+x['thunk_rva'],base+x['thunk_rva']+len(bytes.fromhex(x['thunk_bytes'])),'cr4'))
h=p.k.OpenProcess(0x410,False,pid);assert h
try:
 name=C.create_unicode_buffer(32768);n=p.W.DWORD(32768)
 assert p.k.QueryFullProcessImageNameW(h,0,name,C.byref(n))
 assert Path(name.value).resolve()==(R/'emulator52/86Box.exe').resolve()
 payload=(R/'installer-v10/ntoskrnl.exe.shim.bin').read_bytes()
 assert p.read(h,ram+0x400000+man['shim_rva'],len(payload))==payload
 def stats():return dict(zip(man['stats_fields'],struct.unpack('<11I',p.read(h,ram+0x400000+man['stats_rva'],44))))
 def readva(v,size):
  result=b'';pd=0x18ab000
  while size:
   d=int.from_bytes(p.read(h,ram+pd+(v>>22)*4,4),'little');assert d&1 and not d&128
   t=int.from_bytes(p.read(h,ram+(d&0xfffff000)+((v>>12)&1023)*4,4),'little');assert t&1
   k=min(size,4096-(v&4095));a=(t&0xfffff000)+(v&4095);assert a+k<=32<<20
   result+=p.read(h,ram+a,k);v+=k;size-=k
  return result
 def catalog():
  try:
   table=readva(0x6d2b8,0x42c);s=table[20:0x21c].decode('utf-16le',errors='replace').split('\0')[0]
   assert '\\CatRoot\\' in s
   return dict(entries=struct.unpack_from('<I',table,12)[0],temporary_path=s)
  except (AssertionError,OSError):return dict(unavailable=True)
 def bucket(pc,cs):
  for lo,hi,label in ranges:
   if lo<=pc<hi:return 'patch_'+label
  if cs&3==0:return 'other_kernel'
  for m in modules:
   if m['base']<=pc<m['base']+m['size']:return m['name'].lower()
  return 'other_user'
 initial=stats();start=time.perf_counter();next_check=0;counts=collections.Counter();pcs=collections.Counter();blocks=[];blockcounts=collections.Counter();checkpoints=[];io_time=0;samples=[]
 rng=random.Random(102026)
 while time.perf_counter()-start<duration:
  at=time.perf_counter();cpu=p.read(h,module+0x419d0c0,416);io_time+=time.perf_counter()-at
  pc=struct.unpack_from('<I',cpu,0x44)[0];cs=struct.unpack_from('<H',cpu,0x106)[0];key=bucket(pc,cs)
  counts[key]+=1;blockcounts[key]+=1;pcs[(pc,cs)]+=1;samples.append((round(at-start,6),pc,cs,key))
  elapsed=time.perf_counter()-start
  if elapsed>=next_check:
   point=dict(seconds=round(elapsed,3),samples=len(samples),counts=dict(counts),catalog=catalog(),stats=stats())
   checkpoints.append(point);blocks.append(dict(end_seconds=round(elapsed,3),counts=dict(blockcounts)));blockcounts.clear()
   (out/'progress.json').write_text(json.dumps(point,indent=2));print(json.dumps(point),flush=True);next_check+=30
  time.sleep(rng.uniform(.003,.013))
 final=stats();elapsed=time.perf_counter()-start
 checkpoints.append(dict(seconds=elapsed,catalog=catalog(),stats=final));blocks.append(dict(end_seconds=elapsed,counts=dict(blockcounts)))
 bugcheck=list(struct.unpack('<5I',p.read(h,ram+0x400000+0x810a0,20)))
 report=dict(pid=pid,utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),seconds=elapsed,samples=len(samples),counts=dict(counts),percent={k:round(v/len(samples)*100,3) for k,v in counts.items()},blocks=blocks,top_pcs=[dict(pc=hex(pc),cs=hex(cs),samples=n,bucket=bucket(pc,cs)) for (pc,cs),n in pcs.most_common(30)],checkpoints=checkpoints,counter_delta={k:final[k]-initial[k] for k in ['ud_count','xadd','cmpxchg','bswap','invlpg','native_fallback','native_page_fault']},bugcheck=bugcheck,read_call_seconds=io_time,sampler_process_cpu_seconds=time.process_time(),patch_ranges=[dict(start=hex(a),end=hex(b),name=c) for a,b,c in ranges],kernel_sha256=man['output_sha256'],read_only=True,limitations=['Wall-time PC samples in the emulator are correlated; percentages are approximate, not guest cycle counts.','All other kernel execution is reported separately, including native exception entry/return and memory management.','No A/B comparison: disabling the patch on a 386 prevents a valid identical workload.','Guest virtual address space and module identities were derived from prior PEB/RAM; live snapshots are non-atomic.'])
 (out/'profile.json').write_text(json.dumps(report,indent=2));(out/'samples.json').write_text(json.dumps(samples))
 print(json.dumps({k:report[k] for k in ['seconds','samples','percent','counter_delta','bugcheck','read_call_seconds','sampler_process_cpu_seconds']},indent=2))
finally:p.k.CloseHandle(h)
