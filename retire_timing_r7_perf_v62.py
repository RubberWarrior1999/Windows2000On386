"""Return to one retained RAW after the owned r7 VM stops and CAS is verified."""
import ctypes as C
from ctypes import wintypes as W
import hashlib
import json
import msvcrt
import os

from perf_storage_v59 import R, OUT, sha, verify_manifest, allocation


def main():
    case = OUT/'windows/v62-pilots-r7'
    disk = (case/'vm/disk.img').resolve()
    assert disk == R.resolve()/'reports/performance-v59/windows/v62-pilots-r7/vm/disk.img'
    assert disk.is_file()
    result = json.loads((case/'result.json').read_text())
    assert result.get('stopped_snapshot')
    manifest = OUT/'v62-pilots-r7-disk-CAS.json'
    record = json.loads(manifest.read_text())
    assert record['source'] == str(disk)
    assert verify_manifest(manifest) == record['SHA256']
    keep = OUT/'windows/v62-native-resume/vm/disk.img'
    assert not os.path.samefile(disk, keep)
    report = dict(disk=str(disk), disk_SHA256=record['SHA256'], bytes=record['bytes'],
        allocated_bytes=allocation(disk), manifest=str(manifest), manifest_SHA256=sha(manifest),
        CAS_full_stream_verified=True, result_SHA256=sha(case/'result.json'),
        retired_only_new_owned_r7_RAW=True, protected_checkpoint_modified=False,
        recovery='Use perf_storage_v59.materialize(manifest, NEW target under reports/performance-v59), then copy the retained cfg/NVR and audit all disk paths before boot.',
        sources_and_evidence_retained=True)
    k = C.WinDLL('kernel32', use_last_error=True)
    k.CreateFileW.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, C.c_void_p, W.DWORD, W.DWORD, W.HANDLE]
    k.CreateFileW.restype = W.HANDLE
    k.CloseHandle.argtypes = [W.HANDLE]
    k.SetFileInformationByHandle.argtypes = [W.HANDLE, C.c_int, C.c_void_p, W.DWORD]
    handle = k.CreateFileW(str(disk), 0x80010000, 0, None, 3, 0, None)
    if handle in (None, C.c_void_p(-1).value):
        raise OSError(C.get_last_error(), 'R7 disk busy; preserve RAW and retry after closure')
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY|os.O_BINARY)
    except BaseException:
        k.CloseHandle(handle); raise
    target = case/'retirement.json'; assert not target.exists()
    with os.fdopen(fd, 'rb') as f:
        assert hashlib.file_digest(f, 'sha256').hexdigest() == record['SHA256']
        assert os.fstat(f.fileno()).st_size == record['bytes']
        with target.open('x', encoding='utf-8') as receipt:
            json.dump(dict(report, phase='VERIFIED_BEFORE_REMOVAL'), receipt, indent=2)
            receipt.flush(); os.fsync(receipt.fileno())
        delete = W.BOOL(True)
        if not k.SetFileInformationByHandle(handle, 4, C.byref(delete), C.sizeof(delete)):
            raise OSError(C.get_last_error(), 'RAW retained; recovery verified')
    assert not disk.exists()
    with (case/'retirement-completed.json').open('x', encoding='utf-8') as f:
        json.dump(dict(report, phase='REMOVED'), f, indent=2)
    print('R7_RAW_RETIRED_WITH_VERIFIED_CAS', record['SHA256'], flush=True)


if __name__ == '__main__':
    main()
