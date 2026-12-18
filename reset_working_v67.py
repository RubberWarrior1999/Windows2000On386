"""Replay the pinned reference in-place only after preserving this slot by CAS."""
import ctypes as C
from ctypes import wintypes as W
import gzip,hashlib,json,msvcrt,os,sys,zipfile
from v67_common import *
from perf_storage_v59 import verify_manifest,sparse

def main(previous_label):
    archive=json.loads((OUT/'slot-archives'/(previous_label+'.json')).read_text());assert archive['roundtrip_verified'] and sha(WORK/'disk.img')==archive['disk_SHA256'];assert verify_manifest(archive['manifest'])==archive['disk_SHA256'];assert WORK.resolve()!=BASE.resolve() and WORK.resolve().is_relative_to((STORE/'windows/v67-working').resolve());admit(64<<20);source=json.loads(MANIFEST.read_text());assert source['SHA256']==REFERENCE_SHA
    k=C.WinDLL('kernel32',use_last_error=True);k.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE];k.CreateFileW.restype=W.HANDLE;handle=k.CreateFileW(str(WORK/'disk.img'),0xc0000000,0,None,3,0,None);assert handle not in [None,C.c_void_p(-1).value],'Working disk has an active reader/writer; never reset a live VM';fd=msvcrt.open_osfhandle(handle,os.O_RDWR|os.O_BINARY);digest=hashlib.sha256();count=0
    with os.fdopen(fd,'r+b') as f:
        f.truncate(0);sparse(f)
        for row in source['chunks']:
            data=bytes(row['bytes']) if row['zero'] else gzip.decompress((Path(source['objects'])/(row['SHA256']+'.gz')).read_bytes());assert len(data)==row['bytes'] and hashlib.sha256(data).hexdigest()==row['SHA256'];digest.update(data);count+=len(data)
            if row['zero']:f.seek(len(data),1)
            else:f.write(data)
            assert shutil.disk_usage(R).free>=RESERVE
        f.truncate(count);f.flush();os.fsync(f.fileno());assert digest.hexdigest()==REFERENCE_SHA;f.seek(0);assert hashlib.file_digest(f,'sha256').hexdigest()==REFERENCE_SHA
    reference=json.loads(ARCHIVE.read_text())
    with zipfile.ZipFile(reference['sidecar_archive']) as z:
        for row in reference['sidecars']:
            data=z.read(row['name']);assert hashlib.sha256(data).hexdigest()==row['SHA256'];path=(WORK/row['name']).resolve();assert path.is_relative_to(WORK.resolve());path.parent.mkdir(exist_ok=True,parents=True);path.write_bytes(data)
    (OUT/('reset-after-'+previous_label+'.json')).write_text(json.dumps(dict(prior_archive=previous_label,prior_SHA256=archive['disk_SHA256'],after_SHA256=REFERENCE_SHA,source_reference_unchanged=True,no_new_RAW=True,in_place_replay_verified=True),indent=2));sample('working slot reset in place',True);print('V67_EXISTING_SLOT_RESET_VERIFIED',flush=True)

if __name__=='__main__':main(sys.argv[1])
