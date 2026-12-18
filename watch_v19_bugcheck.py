"""Read-only fast bugcheck watch; saves RAM immediately before an automatic reset."""
from pathlib import Path
import ctypes as C, datetime, hashlib, json, struct, sys, time
R=Path(__file__).resolve().parent
sys.path[:0]=[str(R.parent/'xp486-cpuid'),str(R.parent/'xp486-cpuid/tools/python')]
import probe_guest_memory as p
pid=int(sys.argv[1]) if len(sys.argv)>1 else 6572
capture_label=sys.argv[2] if len(sys.argv)>2 else 'v19-visible-boot-20261013T1229Z'
max_seconds=int(sys.argv[3]) if len(sys.argv)>3 else 300
assert capture_label.replace('-','').isalnum()
previous=json.loads((R/'reports'/capture_label/'capture.json').read_text())
assert previous['pid']==pid
ram_base=int(previous['guest_ram_host_base'],16)
module_base=int(previous['module_host_base'],16)
h=p.k.OpenProcess(0x410,False,pid)
if not h:raise C.WinError(C.get_last_error())
name=C.create_unicode_buffer(32768);n=p.W.DWORD(32768)
assert p.k.QueryFullProcessImageNameW(h,0,name,C.byref(n))
assert Path(name.value).resolve()==(R/'emulator52/86Box.exe').resolve()
stamp=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
out=R/'reports'/('v19-bugcheck-watch-'+stamp);out.mkdir()
start=time.monotonic();samples=[];hit=False
try:
    while time.monotonic()-start<max_seconds:
        values=struct.unpack('<5I',p.read(h,ram_base+0x4810a0,20))
        if values[0]:
            hit=True
            utc=datetime.datetime.now(datetime.timezone.utc).isoformat()
            # Capture RAM before doing slow CPU sampling or analysis.
            ram=b''.join(p.read(h,ram_base+i,1<<20) for i in range(0,32<<20,1<<20))
            cpu=p.read(h,module_base+0x419d0c0,416)
            (out/'guest-ram.bin').write_bytes(ram)
            (out/'cpu-state.bin').write_bytes(cpu)
            report=dict(pid=pid,process=name.value,utc=utc,bugcheck=list(values),
                        guest_ram_host_base=hex(ram_base),module_host_base=hex(module_base),
                        sha256=hashlib.sha256(ram).hexdigest(),read_only=True,
                        live_snapshot_nonatomic=True,pause_confirmed=False)
            (out/'capture.json').write_text(json.dumps(report,indent=2))
            print(json.dumps(dict(report=str(out),**report),indent=2),flush=True)
            break
        time.sleep(.05)
finally:p.k.CloseHandle(h)
if not hit:
    (out/'no-hit.json').write_text(json.dumps(dict(pid=pid,read_only=True,seconds=time.monotonic()-start,bugcheck_observed=False),indent=2))
    print('No bugcheck observed in this watch window.',flush=True)
