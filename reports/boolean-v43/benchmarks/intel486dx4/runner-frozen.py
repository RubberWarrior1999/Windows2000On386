"""Launch only the disposable floppy VM on an unshown Windows desktop.

No SwitchDesktop, production disk, process injection or guest input. Terminate
only the exact child created here after preserving its benchmark RAM/results.
"""
import ctypes as C, ctypes.wintypes as W, subprocess,sys,time,json,struct,statistics,datetime
from pathlib import Path
import direct_386_backend as d
sys.path.insert(0,str(d.R.parent/'xp486-cpuid'))
import probe_guest_memory as p

class SI(C.Structure):
    _fields_=[('cb',W.DWORD),('lpReserved',W.LPWSTR),('lpDesktop',W.LPWSTR),('lpTitle',W.LPWSTR),
      ('dwX',W.DWORD),('dwY',W.DWORD),('dwXSize',W.DWORD),('dwYSize',W.DWORD),('dwXCountChars',W.DWORD),('dwYCountChars',W.DWORD),
      ('dwFillAttribute',W.DWORD),('dwFlags',W.DWORD),('wShowWindow',W.WORD),('cbReserved2',W.WORD),('lpReserved2',C.c_void_p),
      ('hStdInput',W.HANDLE),('hStdOutput',W.HANDLE),('hStdError',W.HANDLE)]
class PI(C.Structure):
    _fields_=[('hProcess',W.HANDLE),('hThread',W.HANDLE),('dwProcessId',W.DWORD),('dwThreadId',W.DWORD)]

def main():
    out=Path('C:\\Users\\user\\Downloads\\win2000-386-plan\\reports\\boolean-v43\\benchmarks\\intel486dx4');plan=json.loads((out/'plan.json').read_text());assert not (out/'result.json').exists()
    exe=Path(plan['exe']);assert d.sha(exe.read_bytes())==plan['exe_sha256'];assert not list(Path(plan['vm']).glob('*.hdd'))
    k=p.k;u=C.WinDLL('user32',use_last_error=True)
    u.CreateDesktopW.argtypes=[W.LPCWSTR,W.LPCWSTR,C.c_void_p,W.DWORD,W.DWORD,C.c_void_p];u.CreateDesktopW.restype=W.HANDLE
    u.CloseDesktop.argtypes=[W.HANDLE];u.CloseDesktop.restype=W.BOOL
    k.CreateProcessW.argtypes=[W.LPCWSTR,W.LPWSTR,C.c_void_p,C.c_void_p,W.BOOL,W.DWORD,C.c_void_p,W.LPCWSTR,C.POINTER(SI),C.POINTER(PI)];k.CreateProcessW.restype=W.BOOL
    k.WaitForSingleObject.argtypes=[W.HANDLE,W.DWORD];k.WaitForSingleObject.restype=W.DWORD
    k.TerminateProcess.argtypes=[W.HANDLE,W.UINT];k.TerminateProcess.restype=W.BOOL
    name='Codex386Bench-'+datetime.datetime.now().strftime('%Y%m%d%H%M%S');desktop=u.CreateDesktopW(name,None,None,0,0x1ff,None)
    if not desktop:raise C.WinError(C.get_last_error())
    child=PI();si=SI();si.cb=C.sizeof(si);si.lpDesktop=name;si.dwFlags=1;si.wShowWindow=0
    args=[str(exe),'-P',plan['vm'],'-R',plan['roms'],'-O',str(out/'global.cfg'),'-L',str(out/'86box.log'),'-N','-W','-V','Private 386 benchmark']
    command=C.create_unicode_buffer(subprocess.list2cmdline(args));ram=None;module=None;result=dict(status='TIMEOUT',private_desktop=name,desktop_shown=False,production_disk_used=False,args=args,utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
    try:
        if not k.CreateProcessW(str(exe),command,None,None,False,0,None,str(exe.parent),C.byref(si),C.byref(child)):raise C.WinError(C.get_last_error())
        result['pid']=child.dwProcessId;print('Private benchmark child',child.dwProcessId,flush=True)
        q=d.pefile.PE(str(exe),fast_load=True);start=time.monotonic();report_at=0
        while time.monotonic()-start<150:
            if k.WaitForSingleObject(child.hProcess,0)==0:result['status']='CHILD_EXITED';break
            if ram is None:
                regions=list(p.regions(child.hProcess))
                candidates=[r.BaseAddress for r in regions if r.Type==0x20000 and r.Protect==4 and 32<<20<=r.RegionSize<=(32<<20)+4096]
                if len(candidates)==1:ram=candidates[0];result['guest_ram_host_base']=hex(ram)
                for base in set(r.AllocationBase for r in regions if r.Type==0x1000000):
                    try:
                        z=d.pefile.PE(data=p.read(child.hProcess,base,4096),fast_load=True)
                        if (z.FILE_HEADER.TimeDateStamp,z.OPTIONAL_HEADER.SizeOfImage)==(q.FILE_HEADER.TimeDateStamp,q.OPTIONAL_HEADER.SizeOfImage):module=base
                    except (OSError,d.pefile.PEFormatError):pass
            if ram:
                head=p.read(child.hProcess,ram+0x6000,20);magic,status,n,reps,ops=struct.unpack('<5I',head)
                if magic==plan['magic'] and status==0x454e4f44:
                    assert (n,reps,ops)==(len(plan['cases']),plan['repeats'],plan['operations_per_sample'])
                    blob=p.read(child.hProcess,ram+0x6040,n*reps*16);(out/'records.bin').write_bytes(blob)
                    records=[dict(zip(('case_id','repeat','ticks','result'),struct.unpack_from('<4I',blob,off))) for off in range(0,len(blob),16)]
                    for record in records:
                        expected=plan['cases'][record['case_id']].get('expected_result')
                        if expected is not None:assert record['result']==expected,(record,expected)
                    reset_edx=struct.unpack('<I',p.read(child.hProcess,ram+0x6014,4))[0];assert reset_edx==plan['expected_reset_edx'],('Wrong actual emulated CPU',hex(reset_edx),plan['CPU']);result.update(status='PASS',observed_reset_EDX=hex(reset_edx),CPU=plan['CPU'],records=records,elapsed_host_seconds=time.monotonic()-start)
                    break
            if time.monotonic()-start>report_at:
                sample=p.read(child.hProcess,module+0x419d0c0,416) if module else None
                print('Waiting',round(time.monotonic()-start),'s','PC',hex(struct.unpack_from('<I',sample,0x44)[0]) if sample else '?',flush=True);report_at+=15
            time.sleep(.2)
        if ram:
            (out/'low-ram.bin').write_bytes(p.read(child.hProcess,ram,0x110000))
        if module:(out/'cpu-final.bin').write_bytes(p.read(child.hProcess,module+0x419d0c0,416))
    finally:
        if child.hProcess:
            if k.WaitForSingleObject(child.hProcess,0)!=0:k.TerminateProcess(child.hProcess,0);k.WaitForSingleObject(child.hProcess,10000)
            k.CloseHandle(child.hThread);k.CloseHandle(child.hProcess)
        u.CloseDesktop(desktop)
    if result['status']=='PASS':
        result['cases']=[]
        for c in plan['cases']:
            ticks=[x['ticks'] for x in result['records'] if x['case_id']==c['id']]
            result['cases'].append(dict(**c,ticks=ticks,median_ticks=statistics.median(ticks),cycles_per_operation_including_loop_and_reset=statistics.median(ticks)*plan['cpu_hz']/plan['PIT_Hz']/plan['operations_per_sample']))
        result['measurement_scope']=plan['scope'];result['not_Windows_workload_profile']=True
    (out/'result.json').write_text(json.dumps(result,indent=2)+'\n');print(result['status'],flush=True)


