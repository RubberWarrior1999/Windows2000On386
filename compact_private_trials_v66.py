"""Archive only this session's stopped v65 private disks; keep one reusable slot.

No protected checkpoint, original source, unique evidence or other project is a
deletion target. CAS is fully verified before an exclusive removal handle opens.
"""
import ctypes as C
from ctypes import wintypes as W
import hashlib
import json
import msvcrt
import os
from pathlib import Path
import re
import time
from perf_storage_v59 import R,OUT as STORE,sha,pack,verify_manifest,allocation
from storage_budget_v66 import OUT,initialize,sample,admit


def main():
    initialize();admit(64<<20,'small')
    k=C.WinDLL('kernel32',use_last_error=True)
    k.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE];k.CreateFileW.restype=W.HANDLE
    k.CloseHandle.argtypes=[W.HANDLE]
    k.SetFileInformationByHandle.argtypes=[W.HANDLE,C.c_int,C.c_void_p,W.DWORD]
    rows=[]
    for name in ['v65r2-consumer-b1','v65r2-consumer-b2','v65r2-consumer-b3','v65r2-consumer-b4',
                 'v65r2-consumer-b5','v65r2-consumer-b7','v65r3-consumer-b1']:
        assert re.fullmatch('v65r[23]-consumer-b[1-9]',name)
        folder=STORE/'windows'/name;path=(folder/'vm/disk.img').resolve()
        assert path.is_relative_to((STORE/'windows').resolve()) and path.parts[-3:]==(name,'vm','disk.img')
        assert path!=(STORE/'windows/v62-native-resume/vm/disk.img').resolve()
        if not path.exists():continue
        stopped=(folder/'result.json').exists() or (OUT/(name+'-resource-stop.json')).exists()
        if name=='v65r2-consumer-b1':
            assert not (R/'reports/performance-v65/revision-r2/windows/b1/86box.log').exists()
            stopped=True
            (OUT/'v65r2-consumer-b1-setup-failure.json').write_text(json.dumps(dict(
                error='CreateDesktopW access denied 5 inside original sandbox',VM_started=False,
                classification='HOST_SETUP_FAILURE_NOT_WINDOWS_FAILURE',source='Recorded tool traceback'),indent=2))
        assert stopped,'No stopped-case evidence for '+name
        manifest=STORE/(name+'-disk-CAS.json')
        if not manifest.exists():pack(path,STORE/'storage/objects',manifest,reserve_bytes=10_000_000_000)
        expected=verify_manifest(manifest);record=json.loads(manifest.read_text())
        assert sha(path)==expected
        row=dict(case=name,path=str(path),SHA256=expected,bytes=path.stat().st_size,
            allocated_bytes=allocation(path),manifest=str(manifest),manifest_SHA256=sha(manifest),
            exact_CAS_roundtrip_verified=True,sidecars={str(p.relative_to(folder/'vm')):sha(p)
                for p in (folder/'vm').rglob('*') if p.is_file() and p!=path},
            keep_reusable_slot=name=='v65r2-consumer-b2',unix=time.time())
        if not row['keep_reusable_slot']:
            handle=k.CreateFileW(str(path),0x80010000,0,None,3,0,None)
            if handle in [None,C.c_void_p(-1).value]:
                row['deferred_winerror']=C.get_last_error();rows.append(row);continue
            fd=msvcrt.open_osfhandle(handle,os.O_RDONLY|os.O_BINARY)
            with os.fdopen(fd,'rb') as stream:
                assert hashlib.file_digest(stream,'sha256').hexdigest()==expected
                row['phase']='EXCLUSIVELY_VERIFIED_BEFORE_REMOVAL'
                with (OUT/'private-raw-compaction.jsonl').open('a') as journal:
                    journal.write(json.dumps(row)+'\n');journal.flush();os.fsync(journal.fileno())
                delete=W.BOOL(True)
                assert k.SetFileInformationByHandle(handle,4,C.byref(delete),C.sizeof(delete)),C.get_last_error()
            assert not path.exists();row['phase']='REMOVED_RECOVERABLE_PRIVATE_RAW'
        else:row['phase']='KEPT_REUSABLE_PRIVATE_SLOT'
        with (OUT/'private-raw-compaction.jsonl').open('a') as journal:
            journal.write(json.dumps(row)+'\n');journal.flush();os.fsync(journal.fileno())
        rows.append(row);print('PRIVATE_CAS_VERIFIED',name,row['phase'],flush=True)
        sample('after '+name)
    (OUT/'private-raw-compaction.json').write_text(json.dumps(rows,indent=2))
    print(json.dumps(sample('compaction complete',full=True),indent=2),flush=True)


if __name__=='__main__':main()
