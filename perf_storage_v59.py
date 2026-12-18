"""Content addressed, lossless lab storage. Protected sources are read only."""
import ctypes as C,gzip,hashlib,json,msvcrt,os,shutil
from ctypes import wintypes as W
from pathlib import Path
R=Path(__file__).resolve().parent
OUT=R/'reports/performance-v59'
BLOCK=1<<20

def sha(path):
    with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def locked_read(path):
    k=C.WinDLL('kernel32',use_last_error=True);k.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE];k.CreateFileW.restype=W.HANDLE;k.CloseHandle.argtypes=[W.HANDLE]
    h=k.CreateFileW(str(Path(path).resolve()),0x80000000,1,None,3,0,None)
    if h in [None,C.c_void_p(-1).value]:raise OSError(C.get_last_error(),'Source has a writer or cannot be opened')
    try:fd=msvcrt.open_osfhandle(h,os.O_RDONLY|os.O_BINARY)
    except BaseException:k.CloseHandle(h);raise
    return os.fdopen(fd,'rb')

def allocation(path):
    k=C.WinDLL('kernel32',use_last_error=True);k.GetCompressedFileSizeW.argtypes=[W.LPCWSTR,C.POINTER(W.DWORD)];k.GetCompressedFileSizeW.restype=W.DWORD
    high=W.DWORD();C.set_last_error(0);low=k.GetCompressedFileSizeW(str(Path(path).resolve()),C.byref(high))
    if low==0xffffffff and C.get_last_error():raise OSError(C.get_last_error())
    return (high.value<<32)|low

def sparse(f):
    k=C.WinDLL('kernel32',use_last_error=True);k.DeviceIoControl.argtypes=[W.HANDLE,W.DWORD,C.c_void_p,W.DWORD,C.c_void_p,W.DWORD,C.POINTER(W.DWORD),C.c_void_p]
    done=W.DWORD()
    if not k.DeviceIoControl(msvcrt.get_osfhandle(f.fileno()),0x900c4,None,0,None,0,C.byref(done),None):raise OSError(C.get_last_error(),'Cannot create sparse clone')

def reserve(path,n=2<<30):
    if shutil.disk_usage(Path(path).parent).free<n:raise OSError('HOST_STORAGE_RESERVE')

def pack(source,store,manifest,expected=None,reserve_bytes=2<<30):
    source,store,manifest=Path(source).resolve(),Path(store).resolve(),Path(manifest).resolve()
    assert store.is_relative_to(OUT.resolve()) and manifest.is_relative_to(OUT.resolve()) and not manifest.exists()
    store.mkdir(parents=True,exist_ok=True);manifest.parent.mkdir(parents=True,exist_ok=True)
    rows=[];whole=hashlib.sha256();size=0;created=0
    with locked_read(source) as f:
        while raw:=f.read(BLOCK):
            whole.update(raw);size+=len(raw);digest=hashlib.sha256(raw).hexdigest();zero=not raw.strip(b'\0')
            if not zero:
                obj=store/(digest+'.gz')
                if not obj.exists():
                    reserve(store,reserve_bytes);packed=gzip.compress(raw,compresslevel=1,mtime=0)
                    with obj.open('xb') as target:target.write(packed)
                    created+=len(packed)
                decoded=gzip.decompress(obj.read_bytes())
                assert len(decoded)==len(raw) and hashlib.sha256(decoded).hexdigest()==digest,'CAS object corrupt'
            rows.append(dict(SHA256=digest,bytes=len(raw),zero=zero))
    if expected is not None:assert whole.hexdigest()==expected,'Source identity mismatch'
    report=dict(schema=1,source=str(source),SHA256=whole.hexdigest(),bytes=size,block_bytes=BLOCK,objects=str(store),chunks=rows,new_compressed_bytes=created,protected_source_modified=False,full_stream_preserved=True)
    with manifest.open('x',encoding='utf-8') as f:json.dump(report,f,indent=2)
    return report

def verify_manifest(manifest):
    record=json.loads(Path(manifest).read_text());store=Path(record['objects']).resolve();assert store.is_relative_to(OUT.resolve());h=hashlib.sha256();count=0
    for row in record['chunks']:
        assert 0<row['bytes']<=BLOCK and len(row['SHA256'])==64 and all(c in '0123456789abcdef' for c in row['SHA256'])
        raw=bytes(row['bytes']) if row['zero'] else gzip.decompress((store/(row['SHA256']+'.gz')).read_bytes())
        assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['SHA256']
        h.update(raw);count+=len(raw)
    assert count==record['bytes'] and h.hexdigest()==record['SHA256'];return h.hexdigest()

def materialize(manifest,target,reserve_bytes=2<<30):
    manifest,target=Path(manifest).resolve(),Path(target).resolve();assert target.is_relative_to(OUT.resolve()) and not target.exists()
    record=json.loads(manifest.read_text());store=Path(record['objects']).resolve();assert store.is_relative_to(OUT.resolve())
    assert record['schema']==1 and record['block_bytes']==BLOCK
    target.parent.mkdir(parents=True,exist_ok=True);tmp=target.with_name(target.name+'.unverified');assert not tmp.exists();h=hashlib.sha256();count=0
    try:
        with tmp.open('xb') as f:
            sparse(f)
            for row in record['chunks']:
                assert 0<row['bytes']<=BLOCK and len(row['SHA256'])==64 and all(c in '0123456789abcdef' for c in row['SHA256'])
                raw=bytes(row['bytes']) if row['zero'] else gzip.decompress((store/(row['SHA256']+'.gz')).read_bytes())
                assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['SHA256'],'CAS block mismatch'
                h.update(raw);count+=len(raw);reserve(target,reserve_bytes)
                if row['zero']:f.seek(len(raw),1)
                else:f.write(raw)
            f.truncate(count);f.flush();os.fsync(f.fileno())
        assert count==record['bytes'] and h.hexdigest()==record['SHA256'] and sha(tmp)==record['SHA256'],'Clone readback mismatch'
        tmp.rename(target)
    except BaseException:
        if tmp.exists():tmp.unlink() # Only this newly created, unverified lab copy.
        raise
    return dict(SHA256=h.hexdigest(),logical_bytes=count,allocated_bytes=allocation(target),source_manifest_SHA256=sha(manifest),sparse=True,readback_verified=True)

def compress_trace(source,target):
    source,target=Path(source).resolve(),Path(target).resolve();assert target.is_relative_to(OUT.resolve()) and not target.exists()
    original=hashlib.sha256();count=0
    with locked_read(source) as f,gzip.open(target,'xb',compresslevel=1) as g:
        while data:=f.read(BLOCK):original.update(data);count+=len(data);g.write(data)
    checked=hashlib.sha256();restored=0
    with gzip.open(target,'rb') as f:
        while data:=f.read(BLOCK):checked.update(data);restored+=len(data)
    assert count==restored and original.hexdigest()==checked.hexdigest()
    return dict(source_SHA256=original.hexdigest(),archive_SHA256=sha(target),source_bytes=count,archive_bytes=target.stat().st_size,roundtrip_verified=True,filtered=False,source_retained=True,reclaimed_bytes=0)
