"""Retire only five exact v63 scratch RAWs after lossless recovery is documented."""
import ctypes as C
from ctypes import wintypes as W
import hashlib,json,msvcrt,os
from perf_storage_v59 import R,OUT,sha,verify_manifest,allocation
CASES=('v63-ring3-b1','v63-ring3-b2','v63-ring3-high-b3','v63-ring3-high-b4','v63-profile-b1')

def main():
    guide=R/'reports/performance-v63/RECUPERACION-ES.md';assert guide.is_file()
    assert json.loads((R/'reports/performance-v63/verification.json').read_text())['checkpoint_read_only']
    k=C.WinDLL('kernel32',use_last_error=True)
    k.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE];k.CreateFileW.restype=W.HANDLE
    k.CloseHandle.argtypes=[W.HANDLE];k.SetFileInformationByHandle.argtypes=[W.HANDLE,C.c_int,C.c_void_p,W.DWORD]
    keep=(OUT/'windows/v62-native-resume/vm/disk.img').resolve();receipts=[]
    for label in CASES:
        case=OUT/'windows'/label;disk=(case/'vm/disk.img').resolve();assert disk==OUT.resolve()/'windows'/label/'vm/disk.img' and disk.is_relative_to(R.resolve())
        if (case/'retirement-completed.json').exists():
            assert not disk.exists();receipts.append(json.loads((case/'retirement-completed.json').read_text()));continue
        assert disk.is_file() and not os.path.samefile(disk,keep)
        result=json.loads((case/'result.json').read_text());snapshot=result['result'] if label=='v63-profile-b1' else result;assert snapshot['stopped_snapshot']
        manifest=OUT/(label+'-disk-CAS.json');record=json.loads(manifest.read_text());assert record['source']==str(disk) and record['bytes']==2265661440
        assert verify_manifest(manifest)==record['SHA256']
        report=dict(case=label,disk=str(disk),disk_SHA256=record['SHA256'],bytes=record['bytes'],allocated_bytes=allocation(disk),manifest=str(manifest),manifest_SHA256=sha(manifest),CAS_full_stream_verified=True,result_SHA256=sha(case/'result.json'),guide_SHA256=sha(guide),protected_checkpoint_modified=False,ISO_modified=False)
        handle=k.CreateFileW(str(disk),0x80010000,0,None,3,0,None)
        if handle in (None,C.c_void_p(-1).value):raise OSError(C.get_last_error(),'Scratch disk busy; preserve it')
        try:fd=msvcrt.open_osfhandle(handle,os.O_RDONLY|os.O_BINARY)
        except BaseException:k.CloseHandle(handle);raise
        with os.fdopen(fd,'rb') as f:
            assert hashlib.file_digest(f,'sha256').hexdigest()==record['SHA256'] and os.fstat(f.fileno()).st_size==record['bytes']
            with (case/'retirement.json').open('x',encoding='utf-8') as receipt:json.dump(dict(report,phase='VERIFIED_BEFORE_REMOVAL'),receipt,indent=2);receipt.flush();os.fsync(receipt.fileno())
            delete=W.BOOL(True);assert k.SetFileInformationByHandle(handle,4,C.byref(delete),C.sizeof(delete)),C.get_last_error()
        assert not disk.exists()
        with (case/'retirement-completed.json').open('x',encoding='utf-8') as receipt:json.dump(dict(report,phase='REMOVED'),receipt,indent=2)
        receipts.append(dict(report,phase='REMOVED'));print('RETIRED_OWNED_V63_RAW',label,flush=True)
    assert keep.is_file() and keep.stat().st_file_attributes&1
    assert set(p.resolve() for p in R.rglob('disk.img'))=={keep}
    dest=R/'reports/performance-v63/storage-final.json';assert not dest.exists();dest.write_text(json.dumps(dict(retired=receipts,retired_allocated_bytes=sum(x['allocated_bytes'] for x in receipts),one_retained_RAW=str(keep),ISO_retained=True,recovery_dependencies_retained=True,other_projects_untouched=True),indent=2))
if __name__=='__main__':main()
