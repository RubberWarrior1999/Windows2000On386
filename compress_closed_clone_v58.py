"""Host NTFS compression of a closed disposable test clone; logical bytes invariant."""
import hashlib,json,subprocess,shutil,sys
from investigate_boot_v58 import OUT
def digest(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(8<<20),b''):h.update(b)
    return h.hexdigest()
def main():
    label=sys.argv[1] if len(sys.argv)>1 else 'checkpoint-applications';assert label in ['checkpoint-applications','control-graphics-long','dx2-chs-extended','dx4-chs-extended','am5x86-chs-extended']
    folder=OUT/'windows'/label;result=json.loads((folder/'result.json').read_text());assert result['stopped_snapshot']
    path=(folder/'vm/disk.img').resolve();assert path.is_relative_to((OUT/'windows').resolve()) and 'protected' not in str(path)
    # Result is produced after the owned VM has been closed. The exclusive
    # Windows open below independently rejects any active emulator disk handle.
    import ctypes as C
    from ctypes import wintypes as W
    k=C.WinDLL('kernel32',use_last_error=True);k.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE];k.CreateFileW.restype=W.HANDLE;k.CloseHandle.argtypes=[W.HANDLE]
    handle=k.CreateFileW(str(path),0x80000000,0,None,3,0,None)
    if handle in (None,C.c_void_p(-1).value):raise OSError(C.get_last_error(),'Clone is not exclusively readable')
    k.CloseHandle(handle)
    before=digest(path);free_before=shutil.disk_usage(path).free
    p=subprocess.run(['compact.exe','/C','/I',str(path)],capture_output=True,creationflags=0x08000000)
    after=digest(path);assert before==after,'Logical image changed'
    report=dict(status='HOST_COMPRESSION_LOGICAL_IMAGE_UNCHANGED',path=str(path),SHA256=after,bytes=path.stat().st_size,free_before=free_before,free_after=shutil.disk_usage(path).free,returncode=p.returncode,output=p.stdout.decode(errors='replace'),protected_checkpoint_changed=False)
    (OUT/('closed-clone-compression-'+label+'.json')).write_text(json.dumps(report,indent=2));print(json.dumps(report),flush=True)
if __name__=='__main__':main()
