"""Read-only poll of shim counters; capture RAM after a native fallback."""
from pathlib import Path
import sys,ctypes as C,struct,json,time,hashlib
R=Path(__file__).resolve().parent;sys.path.insert(0,str(R.parent/'xp486-cpuid'))
import probe_guest_memory as p
pid=int(sys.argv[1]);iteration=int(sys.argv[2]);label=sys.argv[3];seconds=int(sys.argv[4])
out=R/'reports'/label;out.mkdir();assert label.replace('-','').isalnum()
capture_label=sys.argv[5] if len(sys.argv)>5 else f'v{iteration}-live-{pid}'
assert capture_label.replace('-','').isalnum()
capture=json.loads((R/'reports'/capture_label/'capture.json').read_text())
ram_base=int(capture['guest_ram_host_base'],16);module=int(capture['module_host_base'],16)
kernel_name=sys.argv[6] if len(sys.argv)>6 else 'ntkrnlmp.exe'
observe_native='--observe-native' in sys.argv[7:]
assert kernel_name in ('ntkrnlmp.exe','ntoskrnl.exe')
manifest=json.loads((R/f'installer-v{iteration}/{kernel_name}.manifest.json').read_text())
stats_count=len(manifest['stats_fields'])
bugcheck_rva=0x810a0 if kernel_name=='ntoskrnl.exe' else 0x85680
if kernel_name=='ntoskrnl.exe':
 # Installed UP boot was located at physical 4 MiB in this capture.
 saved=(R/'reports'/capture_label/'guest-ram.bin').read_bytes()
 at=0x400000+manifest['shim_rva']
 assert saved[at:at+manifest['shim_size']]==(R/f'installer-v{iteration}/{kernel_name}.shim.bin').read_bytes()
h=p.k.OpenProcess(0x410,False,pid);assert h
try:
 name=C.create_unicode_buffer(32768);n=p.W.DWORD(32768);assert p.k.QueryFullProcessImageNameW(h,0,name,C.byref(n));assert Path(name.value).resolve()==(R/'emulator52/86Box.exe').resolve()
 start=time.monotonic();previous=None;events=[];stop='timeout';last_print=0;last_checkpoint=-30
 previous_pf_count=0;retry_totals={}
 while time.monotonic()-start<seconds:
  if (out/'stop-request').exists():stop='requested_capture';break
  cpu=p.read(h,module+0x419d0c0,416);pc=struct.unpack_from('<I',cpu,0x44)[0]
  head=p.read(h,ram_base+0x400000,64)
  stats=list(struct.unpack('<'+str(stats_count)+'I',p.read(h,ram_base+0x400000+manifest['stats_rva'],stats_count*4))) if head[:2]==b'MZ' else [0]*stats_count
  bugcheck=list(struct.unpack('<5I',p.read(h,ram_base+0x400000+bugcheck_rva,20))) if head[:2]==b'MZ' else [0]*5
  key=stats[:4]+stats[9:]
  now=time.monotonic()-start
  if now-last_checkpoint>=30:
   (out/'progress.json').write_text(json.dumps(dict(pid=pid,iteration=iteration,status='running',seconds=round(now,2),pc=hex(pc),stats=dict(zip(manifest['stats_fields'],stats)),bugcheck_data=bugcheck,observe_native=observe_native,read_only=True),indent=2))
   last_checkpoint=now
  if key!=previous or now-last_print>30:
   event=dict(seconds=round(now,2),pc=hex(pc),stats=dict(zip(manifest['stats_fields'],stats)));events.append(event);previous=key
   if now-last_print>5 or (stats[9] and not observe_native):print(json.dumps(event),flush=True);last_print=now
  if stats[9] and not observe_native:stop='native_fallback';break
  if bugcheck[0]:stop='bugcheck';break
  # Preserve evidence on a recurring synthetic #PF even if native #UD never
  # fires, as happened at HIVESYS in v6. This only stops the read-only monitor.
  if stats[8]<previous_pf_count:retry_totals.clear()
  elif stats[8]>previous_pf_count:
   signature=(stats[1],stats[2]);retry_totals[signature]=retry_totals.get(signature,0)+stats[8]-previous_pf_count
   if retry_totals[signature]>=20000:stop='page_fault_retry_loop';break
  previous_pf_count=stats[8]
  time.sleep(.02)
 cpu=p.read(h,module+0x419d0c0,416);ram=b''.join(p.read(h,ram_base+i,1<<20) for i in range(0,32<<20,1<<20))
 (out/'guest-ram.bin').write_bytes(ram);(out/'cpu-state.bin').write_bytes(cpu)
 report=dict(pid=pid,kernel=kernel_name,stop=stop,seconds=time.monotonic()-start,events=events,stats=dict(zip(manifest['stats_fields'],stats)),sha256=hashlib.sha256(ram).hexdigest(),read_only=True)
 report['bugcheck_data']=bugcheck
 (out/'monitor.json').write_text(json.dumps(report,indent=2));print('Stopped:',stop,flush=True)
 (out/'progress.json').write_text(json.dumps(dict(pid=pid,iteration=iteration,status=stop,seconds=round(report['seconds'],2),stats=report['stats'],read_only=True),indent=2))
finally:p.k.CloseHandle(h)
