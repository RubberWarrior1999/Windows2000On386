"""Replace only explicitly named, stopped v58 scratch RAWs with verified CAS.

Final protected checkpoints, Strict references and ISO are never eligible.
"""
import ctypes as C,json,os,msvcrt,hashlib,sys
from ctypes import wintypes as W
from perf_storage_v59 import R,OUT,pack,verify_manifest,sha

def main(label):
    assert label in ['checkpoint-applications','checkpoint-child-drive','control-combined-serial','checkpoint-load-child']
    folder=R/'reports/performance-v58/windows'/label;disk=(folder/'vm/disk.img').resolve();assert disk==R.resolve()/'reports/performance-v58/windows'/label/'vm/disk.img'
    result=json.loads((folder/'result.json').read_text());old=json.loads((folder/'final-image-identity.json').read_text());assert result['stopped_snapshot'] and sha(folder/'result.json')==old['result_SHA256']
    manifest=OUT/'storage'/(label+'.json')
    if not manifest.exists():pack(disk,OUT/'storage/objects',manifest,old['disk_SHA256'],reserve_bytes=512<<20)
    assert verify_manifest(manifest)==old['disk_SHA256']
    # Exclusive handle spans the final hash and deletion decision, closing the
    # race between an earlier 'stopped' result and a new writer or reader.
    k=C.WinDLL('kernel32',use_last_error=True);k.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE];k.CreateFileW.restype=W.HANDLE;k.CloseHandle.argtypes=[W.HANDLE]
    h=k.CreateFileW(str(disk),0x80010000,0,None,3,0,None)
    if h in [None,C.c_void_p(-1).value]:raise OSError(C.get_last_error(),'Disposable disk is in use; keep RAW')
    try:fd=msvcrt.open_osfhandle(h,os.O_RDONLY|os.O_BINARY)
    except BaseException:k.CloseHandle(h);raise
    with os.fdopen(fd,'rb') as f:
        assert hashlib.file_digest(f,'sha256').hexdigest()==old['disk_SHA256']
        record=dict(original_path=str(disk),original_SHA256=old['disk_SHA256'],manifest=str(manifest),manifest_SHA256=sha(manifest),roundtrip_verified=True,protected_checkpoint=False,Strict=False,ISO=False,recovery='perf_storage_v59.materialize(manifest, a NEW target under reports/performance-v59); full logical SHA is verified before publishing',original_bytes=os.fstat(f.fileno()).st_size)
        receipt=folder/'deduplicated-storage-v59.json';assert not receipt.exists();receipt.write_text(json.dumps(record,indent=2))
        k.SetFileInformationByHandle.argtypes=[W.HANDLE,C.c_int,C.c_void_p,W.DWORD];delete=W.BOOL(True)
        if not k.SetFileInformationByHandle(h,4,C.byref(delete),C.sizeof(delete)):raise OSError(C.get_last_error(),'Verified archive retained, RAW not removed')
    assert not disk.exists();print('VERIFIED DISPOSABLE RAW ARCHIVED',label,old['disk_SHA256'],flush=True)

if __name__=='__main__':main(sys.argv[1])
