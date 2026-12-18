"""Hold only the obsolete host observer at a verified wait; never pause the guest.

The active observer predates removal of its 1800s post-checkpoint deadline.
An independent read-only watcher continues observing native Windows shutdown.
"""
import ctypes as C
from ctypes import wintypes as W
import json,struct,sys,time
from run_original_boot_v66 import probe
from storage_budget_v66 import OUT

class ThreadEntry(C.Structure):
    _fields_=[('size',W.DWORD),('usage',W.DWORD),('tid',W.DWORD),('pid',W.DWORD),('priority',W.LONG),('delta',W.LONG),('flags',W.DWORD)]

def main(number,resume=False):
    case=OUT/'original-boot'/f'run{number:02d}';owner=json.loads((case/'owner.json').read_text());record=case/'observer-held.json'
    if '--wait' in sys.argv and not resume:
        print('WAITING_FOR_COMPLETED_WARM_CHECKPOINT_NO_PROCESS_CHANGES',flush=True)
        began=time.monotonic()
        while True:
            assert not (case/'result.json').exists(),'Observer already ended; no action taken'
            if (case/'checkpoint-3.json').exists():
                progress=json.loads((case/'progress.jsonl').read_text().splitlines()[-1])
                if progress.get('phase',[0,0])[1]==3 and progress['phase'][15]==0x66ba5ead:break
            assert time.monotonic()-began<1800,'Bounded observer hold was not reached'
            time.sleep(1)
    k=C.WinDLL('kernel32',use_last_error=True);nt=C.WinDLL('ntdll')
    for name,types,result in [('OpenProcess',[W.DWORD,W.BOOL,W.DWORD],W.HANDLE),('OpenThread',[W.DWORD,W.BOOL,W.DWORD],W.HANDLE),('CreateToolhelp32Snapshot',[W.DWORD,W.DWORD],W.HANDLE),('CloseHandle',[W.HANDLE],W.BOOL),('GetThreadContext',[W.HANDLE,C.c_void_p],W.BOOL),('GetThreadTimes',[W.HANDLE,C.c_void_p,C.c_void_p,C.c_void_p,C.c_void_p],W.BOOL),('WaitForSingleObject',[W.HANDLE,W.DWORD],W.DWORD)]:
        f=getattr(k,name);f.argtypes=types;f.restype=result
    for name in ['Thread32First','Thread32Next']:
        f=getattr(k,name);f.argtypes=[W.HANDLE,C.POINTER(ThreadEntry)];f.restype=W.BOOL
    nt.NtQueryInformationProcess.argtypes=[W.HANDLE,W.ULONG,C.c_void_p,W.ULONG,C.c_void_p]
    nt.NtQueryInformationThread.argtypes=[W.HANDLE,W.ULONG,C.c_void_p,W.ULONG,C.c_void_p]
    nt.NtSuspendProcess.argtypes=[W.HANDLE];nt.NtResumeProcess.argtypes=[W.HANDLE]
    vm=k.OpenProcess(0x101000,False,owner['pid']);assert vm
    info=C.create_string_buffer(48);assert nt.NtQueryInformationProcess(vm,0,info,48,None)==0
    observer=struct.unpack_from('<Q',info.raw,40)[0];h=k.OpenProcess(0x101810,False,observer);assert h
    def threads(pid):
        snap=k.CreateToolhelp32Snapshot(4,0);assert snap and snap!=C.c_void_p(-1).value
        try:
            e=ThreadEntry();e.size=C.sizeof(e);ok=k.Thread32First(snap,C.byref(e));result=[]
            while ok:
                if e.pid==pid:result.append(e.tid)
                ok=k.Thread32Next(snap,C.byref(e))
            return result
        finally:k.CloseHandle(snap)
    try:
        # Bind the controller identity to the actual parent of the exact case VM.
        need=W.ULONG();nt.NtQueryInformationProcess(h,60,None,0,C.byref(need));assert 0<need.value<65536
        command=C.create_string_buffer(need.value);assert nt.NtQueryInformationProcess(h,60,command,need.value,None)==0
        length=struct.unpack_from('<H',command.raw,0)[0];pointer=struct.unpack_from('<Q',command.raw,8)[0];line=C.wstring_at(pointer,length//2)
        assert f'run_original_boot_v66.py {number}' in line
        if resume:
            saved=json.loads(record.read_text());assert saved['observer_pid']==observer and saved['VM_pid']==owner['pid']
            assert (case/'native-clean-shutdown-qualified.json').exists() and k.WaitForSingleObject(vm,0)==0
            assert nt.NtResumeProcess(h)==0
            (case/'observer-resumed.json').write_text(json.dumps(dict(unix=time.time(),observer_pid=observer,VM_already_native_stopped_and_closed=True),indent=2));print('OBSERVER_RESUMED_AFTER_NATIVE_STOP',flush=True);return
        assert not record.exists()
        if '--handoff' in sys.argv:
            assert (case/'checkpoint-2-independent.json').exists()
        else:
            assert (case/'checkpoint-3.json').exists()
            progress=json.loads((case/'progress.jsonl').read_text().splitlines()[-1]);assert progress['phase'][1]==3 and progress['phase'][15]==0x66ba5ead
        assert not (case/'result.json').exists()
        ts=[]
        for tid in threads(observer):
            th=k.OpenThread(0x48,False,tid)
            if not th:continue
            try:
                values=[C.c_ulonglong() for _ in range(4)];assert k.GetThreadTimes(th,*[C.byref(v) for v in values]);ts.append((values[0].value,tid))
            finally:k.CloseHandle(th)
        assert ts;main_tid=min(ts)[1];wait=C.cast(nt.NtWaitForSingleObject,C.c_void_p).value
        # The same KnownDLL wait stub must be mapped byte-identically in the observer.
        assert probe.read(h,wait,32)==C.string_at(wait,32)
        for attempt in range(40):
            assert nt.NtSuspendProcess(h)==0;keep=False
            try:
                th=k.OpenThread(0x48,False,main_tid);assert th
                try:
                    raw=C.create_string_buffer(1248);address=(C.addressof(raw)+15)&~15;C.memset(address,0,1232);C.c_uint32.from_address(address+48).value=0x100001;assert k.GetThreadContext(th,address);rip=C.c_ulonglong.from_address(address+248).value
                finally:k.CloseHandle(th)
                counts=[]
                for tid in threads(owner['pid']):
                    th=k.OpenThread(0x40,False,tid)
                    if not th:continue
                    try:
                        count=W.ULONG();assert nt.NtQueryInformationThread(th,35,C.byref(count),4,None)==0;counts.append(count.value)
                    finally:k.CloseHandle(th)
                if wait<=rip<wait+32 and counts and not any(counts):
                    result=dict(unix=time.time(),observer_pid=observer,observer_main_tid=main_tid,observer_command=line,VM_pid=owner['pid'],observer_RIP=hex(rip),source_wait_stub=hex(wait),VM_thread_suspend_counts=counts,VM_paused_by_action=False,guest_memory_written=False,reason='Prevent obsolete1800second observer close; independent watcher and native guest continue')
                    record.write_text(json.dumps(result,indent=2));keep=True;print('HOST_OBSERVER_HELD_GUEST_CONTINUES',flush=True);return
            finally:
                if not keep:assert nt.NtResumeProcess(h)==0
            time.sleep(.25)
        raise RuntimeError('No qualified observer wait; observer left running')
    finally:k.CloseHandle(h);k.CloseHandle(vm)

if __name__=='__main__':main(int(sys.argv[1]),'--resume' in sys.argv)
