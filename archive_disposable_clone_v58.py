"""Archive evidence of explicitly disposable completed controls, not checkpoints."""
import ctypes as C,hashlib,json,sys
from ctypes import wintypes as W
from recover_windows_v57x import FAT16
from investigate_boot_v58 import OUT
def main():
    label=sys.argv[1];assert label in ['control-mirror-reference','control-graphics-long','dx2-chs-extended','dx4-chs-extended','am5x86-chs-extended','dx2-chs-extended-isa','dx2-chs-extended-ami471','checkpoint-graphics-r2']
    folder=OUT/'windows'/label;path=(folder/'vm/disk.img').resolve();assert path==OUT.resolve()/'windows'/label/'vm/disk.img'
    result=json.loads((folder/'result.json').read_text());assert result.get('stopped_snapshot') or result.get('classification')=='HARNESS_ERROR'
    k=C.WinDLL('kernel32',use_last_error=True);k.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE];k.CreateFileW.restype=W.HANDLE;k.CloseHandle.argtypes=[W.HANDLE]
    handle=k.CreateFileW(str(path),0x80000000,0,None,3,0,None)
    if handle in (None,C.c_void_p(-1).value):raise OSError(C.get_last_error(),'Disk still in use')
    k.CloseHandle(handle)
    fs=FAT16(path)
    try:logs={p:fs.content(p).decode(errors='replace') for p in ['/B58MIR.TXT','/B58MR2.TXT','/B58GDI.TXT'] if p in fs.files}
    finally:fs.close()
    h=hashlib.sha256()
    with path.open('rb') as f:
        for b in iter(lambda:f.read(8<<20),b''):h.update(b)
    plan=json.loads((folder/'plan.json').read_text());report=dict(status='DISPOSABLE_TEST_DISK_EVIDENCE_ARCHIVED',disk_path=str(path),disk_sha256=h.hexdigest(),disk_bytes=path.stat().st_size,source_checkpoint_sha256=plan['source_checkpoint_sha256'],plan_SHA256=hashlib.sha256((folder/'plan.json').read_bytes()).hexdigest(),result_SHA256=hashlib.sha256((folder/'result.json').read_bytes()).hexdigest(),guest_logs=logs,protected_checkpoint=False,ISO=False,strict_reference=False,recovery='Create a fresh clone of the recorded source checkpoint with the binaries/configuration in plan.json; this does not reproduce mutable runtime state',mutable_state_discarded_if_cleaned=True)
    target=folder/'disposable-disk-evidence.json';assert not target.exists();target.write_text(json.dumps(report,indent=2));print(str(target),flush=True)
if __name__=='__main__':main()
