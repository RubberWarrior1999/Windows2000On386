"""One bounded32MiB diagnostic from the exact owned post-restart VM."""
import ctypes as C
from ctypes import wintypes as W
import gzip,hashlib,json,struct,time,sys
from perf_storage_v59 import R,sha
from storage_budget_v66 import OUT,admit
from observer_callers_reader_perf_v64 import Reader
import observer_reader_perf_v63 as host
import recover_windows_v57x as rec


def main(experiment='msvcrt-integration-r2'):
    assert experiment in ['msvcrt-integration-r2','msvcrt-integration-r5','io-persistence-r5']
    admit(40<<20,'large');case=OUT/experiment/('run02' if experiment=='msvcrt-integration-r2' else 'run01');owner=json.loads((case/'owner.json').read_text());reader=Reader()
    k=C.WinDLL('kernel32',use_last_error=True);k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE;k.CloseHandle.argtypes=[W.HANDLE]
    k.QueryFullProcessImageNameW.argtypes=[W.HANDLE,W.DWORD,W.LPWSTR,C.POINTER(W.DWORD)]
    handle=k.OpenProcess(0xc10,False,owner['pid']);assert handle,C.get_last_error();paused=False
    try:
        name=C.create_unicode_buffer(32768);n=W.DWORD(len(name));assert k.QueryFullProcessImageNameW(handle,0,name,C.byref(n));assert name.value.lower()==str(reader.exe).lower()
        assert reader.nt.NtSuspendProcess(handle)==0;paused=True
        ram,counters=reader.capture(handle);base=reader.base(handle);cr3=struct.unpack('<I',host.probe.read(handle,base+reader.symbols['cr3'][0],4))[0]
        prefix=host.probe.read(handle,base+reader.symbols['cpu_state'][0],96)
        stem='desktop-no-probe' if experiment=='msvcrt-integration-r5' else 'post-restart-kernel-only'
        out=case/(stem+'-RAM.gz');assert not out.exists()
        with gzip.open(out,'xb',compresslevel=1) as f:f.write(ram)
        assert hashlib.sha256(gzip.decompress(out.read_bytes())).digest()==hashlib.sha256(ram).digest()
        receipt=dict(status='BOUNDED_POST_RESTART_OBSERVATION_NOT_CRASH_CERTIFICATE',pid=owner['pid'],unix=time.time(),
            RAM_bytes=len(ram),RAM_SHA256=hashlib.sha256(ram).hexdigest(),archive_SHA256=sha(out),archive_bytes=out.stat().st_size,
            roundtrip_verified=True,raw_RAM_duplicate_created=False,guest_memory_written=False,active_guest_CR3=cr3,
            CPU_prefix_hex=prefix.hex(),actual_CPU=counters['actual_CPU'],model_tsc=counters['model_tsc'],system=rec.summary(ram),
            interpretation='Normal reboot requested; second consumer not observed within this boot budget. No claim of a Windows bugcheck or final storage diagnosis.')
        if experiment=='msvcrt-integration-r5':
            receipt.update(status='BOUNDED_DESKTOP_OBSERVATION_NO_WORKLOAD_CHECKPOINT',interpretation='Cold boot reached desktop; no first consumer checkpoint observed. This is startup diagnosis, not a Windows bugcheck or candidate-equivalence result.')
        (case/(stem+'.json')).write_text(json.dumps(receipt,indent=2));print(receipt['status'],receipt['archive_bytes'],flush=True)
    finally:
        if paused:assert reader.nt.NtResumeProcess(handle)==0
        k.CloseHandle(handle)


if __name__=='__main__':main(sys.argv[1] if len(sys.argv)>1 else 'msvcrt-integration-r2')
