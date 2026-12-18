"""Owned emulator lifecycle: native guest evidence and graceful host close.

No host desktop activation, screenshots, GUI input, or guest memory writes.
WM_CLOSE is used solely as the normal close request to our exact child after
capture; its result is distinct from a clean shutdown of guest Windows.
"""
import ctypes as C,ctypes.wintypes as W,inspect,struct,gzip,sys,time,re,argparse
from v66_common import *
from prepare_movzx_windows_v47 import FAT16,NT4
from fat_paths_v66 import FATPaths
from boot_profiles_v58 import Host
from inspect_windows_events_v66 import parse
import recover_windows_v57x as rec
sys.path.insert(0,str(NT4));import boot_86box_private_v14 as private
LAST=None;STABLE=0;ACTIVE_LABEL=None;CONTROLLER_PREFIX='DX66'

def close_owned(desktop,pid,handle,k):
    user=C.WinDLL('user32',use_last_error=True);rows=[];callback_type=C.WINFUNCTYPE(W.BOOL,W.HWND,W.LPARAM)
    user.EnumDesktopWindows.argtypes=[W.HANDLE,callback_type,W.LPARAM];user.GetWindowThreadProcessId.argtypes=[W.HWND,C.POINTER(W.DWORD)];user.GetWindowTextW.argtypes=[W.HWND,W.LPWSTR,C.c_int];user.PostMessageW.argtypes=[W.HWND,W.UINT,W.WPARAM,W.LPARAM]
    def visit(window,param):
        owner=W.DWORD();user.GetWindowThreadProcessId(window,C.byref(owner))
        if owner.value==pid:
            title=C.create_unicode_buffer(2048);user.GetWindowTextW(window,title,len(title))
            if '86box' in title.value.lower():rows.append(dict(window=int(window),title=title.value))
        return True
    callback=callback_type(visit);assert user.EnumDesktopWindows(desktop,callback,0)
    for row in rows:assert user.PostMessageW(row['window'],0x10,0,0)
    for _ in range(6):
        if k.WaitForSingleObject(handle,5000)==0:return dict(request='Normal WM_CLOSE to exact owned hidden emulator',windows=rows,process_exited=True,forced=False,Windows_clean_shutdown_inferred=False)
    return dict(request='Normal WM_CLOSE',windows=rows,process_exited=False,forced=False,Windows_clean_shutdown_inferred=False)

def disk_state():
    fs=FATPaths(PRIVATE)
    try:
        phasepath='/'+CONTROLLER_PREFIX+'.PHS';logpath='/'+CONTROLLER_PREFIX+'CTL.TXT';phase=fs.content(phasepath) if fs.exists(phasepath) else b'';log=fs.content(logpath) if fs.exists(logpath) else b'';events=parse(fs.content('/WINNT.1/SYSTEM32/CONFIG/SYSEVENT.EVT'))
        latest=lambda event:max((r['number'] for r in events['records'] if r['source']=='EventLog' and r['event_ID']==event),default=0)
        hive=fs.content('/WINNT.1/SYSTEM32/CONFIG/SYSTEM',limit=512);sequence=struct.unpack_from('<II',hive,4);boot=fs.read(fs.base,512);header=struct.unpack_from('<H',fs.fat,2)[0]
        row=dict(phase=struct.unpack('<I',phase)[0] if len(phase)==4 else None,controller_log_sha256=hashlib.sha256(log).hexdigest(),controller_log=log.decode('ascii',errors='backslashreplace'),latest6005=latest(6005),latest6006=latest(6006),event_records_complete=events['all_active_records_found'],FAT_entry1=header,boot_dirty_flags=boot[0x25],hive_sequence=list(sequence),FAT_copies_equal=fs.read(fs.base+(fs.res+fs.spf)*fs.bps,len(fs.fat))==fs.fat)
        row['native_shutdown_evidence_ready']=row['phase']==2 and b'REBOOT_REACHED_STARTUP\r\n' in log and b'NATIVE_SHUTDOWN_REQUEST\r\n' in log and b'CONTROLLER_BLOCKED' not in log and row['latest6006']>row['latest6005']>0 and row['event_records_complete'] and sequence[0]==sequence[1] and bool(header&0x8000) and not boot[0x25]&1 and row['FAT_copies_equal']
        return row
    finally:fs.close()

def summary(data):
    global LAST,STABLE
    result=rec.summary(data);result.pop('screen_text',None);result['shared_SSD_free_bytes']=shutil.disk_usage(R).free
    try:state=disk_state()
    except Exception as error:state=dict(native_shutdown_evidence_ready=False,pending_live_snapshot=type(error).__name__+':'+str(error))
    key={k:v for k,v in state.items() if k!='controller_log'}
    STABLE=STABLE+1 if key==LAST and state['native_shutdown_evidence_ready'] else 0;LAST=key
    result['native_lifecycle']=state;result['stable_native_shutdown_samples']=STABLE
    result['operator_stop_requested']=bool(ACTIVE_LABEL and (O/'Windows/native-COM'/f'{ACTIVE_LABEL}.stop.json').exists())
    return result

def run(label='v66-native-COM-r1',seconds=2700):
    global ACTIVE_LABEL,LAST,STABLE
    ACTIVE_LABEL=label;LAST=None;STABLE=0
    storage(extra=64<<20,large=True);host=Host(R.parent/'superopt-host-resources-v27.sqlite',cap=8,ram_mb=4096);lease=None
    try:
        deadline=time.monotonic()+120
        while lease is None and time.monotonic()<deadline:
            lease=host.acquire(tokens=1,ram_mb=768)
            if lease is None:time.sleep(1)
        assert lease,'Shared resource lease unavailable'
        cfg=(PRIVATE.parent/'86box.cfg').read_text(encoding='utf-8-sig');cfg=re.sub(r'^hdd_01_fn\s*=.*$',lambda m:'hdd_01_fn = '+PRIVATE.as_posix(),cfg,flags=re.M);assert '.iso' not in cfg.lower();(PRIVATE.parent/'86box.cfg').write_text(cfg)
        save(f'Windows/native-COM/{label}-input.json',dict(config=cfg,seconds=seconds,harness_SHA256=sha(Path(__file__)),controller_prefix=CONTROLLER_PREFIX,HAL_repair='boot/HAL-location-repair.json',host_shutdown_is_distinct_from_guest_shutdown=True))
        from host_resources import bind
        private.on_start=lambda pid:bind(host.path,lease,extra=pid)
        private.ROOT=R;source=inspect.getsource(private.main)
        source=source.replace("exe=ROOT/'emulator52/86Box.exe'",'exe=Path('+repr(str(NT4/'emulator52/86Box.exe'))+')').replace('0,0x87,None','0,0xc7,None').replace("args=[str(exe),'-P'","args=[str(exe),'--noconfirm','-P'")
        source=source.replace('result=None;logon_started=None','result=None;logon_started=None;suspended=False')
        source=source.replace('info=PROCESSINFO()','info=PROCESSINFO();suspended=False')
        source=source.replace('kernel.CloseHandle(info.hThread);print','kernel.CloseHandle(info.hThread);on_start(info.dwProcessId);print')
        needle="        (out/'guest-ram.bin').write_bytes(data);result=summarize(data)"
        assert source.count(needle)==1
        replacement="""        nt=C.WinDLL('ntdll');nt.NtSuspendProcess.argtypes=[W.HANDLE];nt.NtResumeProcess.argtypes=[W.HANDLE]
        assert nt.NtSuspendProcess(info.hProcess)==0;suspended=True
        data=b''.join(probe.read(info.hProcess,base+i,min(1<<20,size-i)) for i in range(0,size,1<<20))
        (out/'guest-ram.bin').write_bytes(data);result=summarize(data)"""
        source=source.replace(needle,replacement).replace('stopped_snapshot=False','stopped_snapshot=True')
        needle='            if kernel.WaitForSingleObject(info.hProcess,0)==258:kernel.TerminateProcess(info.hProcess,0);kernel.WaitForSingleObject(info.hProcess,5000)'
        replacement="""            if suspended:assert nt.NtResumeProcess(info.hProcess)==0;suspended=False
            try:receipt=close_owned(desktop,info.dwProcessId,info.hProcess,kernel)
            except Exception as error:receipt=dict(error=str(error),process_exited=False,forced=False)
            if kernel.WaitForSingleObject(info.hProcess,0)==258:
                receipt['forced']=True;kernel.TerminateProcess(info.hProcess,0);kernel.WaitForSingleObject(info.hProcess,5000)
            (out/'host-close.json').write_text(json.dumps(receipt,indent=2))"""
        assert source.count(needle)==1;source=source.replace(needle,replacement);private.close_owned=close_owned
        def capture_policy():
            try:sample=storage(extra=64<<20,large=True);return dict(allow=True,free_bytes=sample['free_bytes'],growth_limit_bytes=read(O/'session.json')['growth_limit_bytes'])
            except RuntimeError as error:return dict(allow=False,reason=str(error),free_bytes=shutil.disk_usage(R).free)
        private.capture_policy=capture_policy
        capture="        (out/'guest-ram.bin').write_bytes(data);result=summarize(data)"
        assert source.count(capture)==1
        source=source.replace(capture,"        policy=capture_policy()\n        if policy['allow']:(out/'guest-ram.bin').write_bytes(data)\n        else:(out/'capture-skipped.json').write_text(json.dumps(policy,indent=2))\n        result=summarize(data);result['capture_policy']=policy")
        save(f'Windows/native-COM/{label}-generated-harness.json',dict(source=source,SHA256=hashlib.sha256(source.encode()).hexdigest(),dependencies={str(Path(m.__file__)):sha(Path(m.__file__)) for m in (rec,private,sys.modules[parse.__module__],sys.modules[FATPaths.__module__])},controller_prefix=CONTROLLER_PREFIX))
        exec(compile(source,'owned-native-lifecycle-v66','exec'),private.__dict__)
        sys.argv=[sys.argv[0],label,str(seconds)];private.main(vm_dir=PRIVATE.parent,summary_fn=summary,post_logon_seconds=999999,stop_when=lambda r:r.get('stable_native_shutdown_samples',0)>=2 or r.get('operator_stop_requested'),cpu_label='am386-dx40')
    finally:
        if lease:host.release(lease)
        host.close()
    p=R/'reports'/label/'guest-ram.bin'
    if p.exists():
        storage();raw=p.read_bytes();dest=p.with_suffix('.bin.gz');dest.write_bytes(gzip.compress(raw,mtime=0));assert gzip.decompress(dest.read_bytes())==raw;p.unlink()
    save(f'Windows/native-COM/{label}-post-run-disk.json',disk_state());storage()

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--label',default='v66-native-COM-r1');p.add_argument('--seconds',type=int,default=2700);p.add_argument('--controller-prefix',choices=['DX66','BX66','BX67','BX68','BX69'],default='DX66');a=p.parse_args();CONTROLLER_PREFIX=a.controller_prefix;run(a.label,a.seconds)
