"""Verified sector delta to preserve the problematic private disk, no full copy."""
import argparse,gzip,struct,ctypes as C,ctypes.wintypes as W,msvcrt
from v66_common import *
MAGIC=b'V66D1\0\0\0';BLOCK=4096
def locked(path):
    kernel=C.WinDLL('kernel32',use_last_error=True);kernel.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE];kernel.CreateFileW.restype=W.HANDLE
    handle=kernel.CreateFileW(str(path),0x80000000,1,None,3,0,None)
    if handle==W.HANDLE(-1).value:raise C.WinError(C.get_last_error())
    return os.fdopen(msvcrt.open_osfhandle(handle,os.O_RDONLY|os.O_BINARY),'rb')
def verify(delta):
    manifest=read(delta.with_suffix('.json'));digest=hashlib.sha256();position=0
    with locked(MASTER) as base,gzip.open(delta,'rb') as patch:
        assert patch.read(8)==MAGIC;size,block=struct.unpack('<QI',patch.read(12));assert size==MASTER.stat().st_size and block==BLOCK
        while True:
            header=patch.read(12)
            if not header:break
            assert len(header)==12;at,length=struct.unpack('<QI',header);assert position<=at<size and 0<length<=BLOCK
            while position<at:
                raw=base.read(min(1<<20,at-position));assert raw;digest.update(raw);position+=len(raw)
            replacement=patch.read(length);assert len(replacement)==length;digest.update(replacement);base.seek(length,1);position+=length
        for raw in iter(lambda:base.read(1<<20),b''):digest.update(raw);position+=len(raw)
    assert position==size and digest.hexdigest()==manifest['target_sha256'];return digest.hexdigest()
def archive(label='private-v65'):
    assert label.replace('-','').isalnum()
    storage(extra=512<<20,large=True);dest=O/'boot'/f'{label}.delta.gz';assert not dest.exists();size=MASTER.stat().st_size;assert PRIVATE.stat().st_size==size;basehash=hashlib.sha256();targethash=hashlib.sha256();blocks=0;changed=0
    with locked(MASTER) as base,locked(PRIVATE) as target,gzip.open(dest,'xb',compresslevel=6) as patch:
        patch.write(MAGIC+struct.pack('<QI',size,BLOCK));position=0
        while True:
            a=base.read(1<<20);b=target.read(1<<20);assert len(a)==len(b)
            if not a:break
            basehash.update(a);targethash.update(b)
            if a!=b:
                for n in range(0,len(a),BLOCK):
                    if a[n:n+BLOCK]!=b[n:n+BLOCK]:part=b[n:n+BLOCK];patch.write(struct.pack('<QI',position+n,len(part))+part);blocks+=1;changed+=len(part)
            position+=len(a)
            if position%(256<<20)==0:
                patch.flush();assert dest.stat().st_size<512<<20;print('Delta',position,'bytes read;',blocks,'changed blocks',flush=True)
    assert basehash.hexdigest()==EXPECTED
    manifest=dict(base=str(MASTER),base_sha256=basehash.hexdigest(),target=str(PRIVATE),target_sha256=targethash.hexdigest(),logical_bytes=size,changed_blocks=blocks,changed_bytes=changed,delta_bytes=dest.stat().st_size,delta_sha256=sha(dest),format='8-byte magic, little-endian QI size/block; repeated QI offset/length + target bytes; gzip; no removed bytes',reconstruction_verified=False)
    save(f'boot/{label}.delta.json',manifest);verify(dest);manifest['reconstruction_verified']=True;save(f'boot/{label}.delta.json',manifest);print('Delta verified',blocks,dest.stat().st_size,flush=True)
def reset_private():
    dest=O/'boot/private-v65.delta.gz';manifest=read(dest.with_suffix('.json'));assert manifest['reconstruction_verified'] and verify(dest)==manifest['target_sha256']
    assert PRIVATE.resolve()==(V65/'Windows/vm/disk.img').resolve() and PRIVATE.resolve()!=MASTER.resolve();storage(extra=64<<20,large=True)
    repaired=O/'boot/private-repaired.delta.gz';assert repaired.exists() and verify(repaired)==read(repaired.with_suffix('.json'))['target_sha256']
    with locked(PRIVATE) as current:assert hashlib.file_digest(current,'sha256').hexdigest()==read(repaired.with_suffix('.json'))['target_sha256'],'Preserve current state before reuse'
    with locked(MASTER) as source:
        assert hashlib.file_digest(source,'sha256').hexdigest()==EXPECTED;source.seek(0)
        with PRIVATE.open('r+b') as target:
            shutil.copyfileobj(source,target,8<<20);target.flush();os.fsync(target.fileno())
    with PRIVATE.open('rb') as target:assert hashlib.file_digest(target,'sha256').hexdigest()==EXPECTED
    save('boot/reset-private.json',dict(master_sha256=EXPECTED,private_sha256=EXPECTED,prior_disk_retained_by_verified_delta=str(dest),new_full_disk_created=False))
    print('Existing private disk reset exactly; problematic prior state recoverable')

def restore(delta,preserved):
    """Materialize a verified archived state in the same private file only."""
    delta=Path(delta);preserved=Path(preserved);assert delta.resolve().is_relative_to((O/'boot').resolve()) and preserved.resolve().is_relative_to((O/'boot').resolve());manifest=read(delta.with_suffix('.json'));assert manifest['reconstruction_verified'];assert verify(delta)==manifest['target_sha256'];storage(extra=64<<20,large=True)
    current_manifest=read(preserved.with_suffix('.json'));assert current_manifest['reconstruction_verified'] and verify(preserved)==current_manifest['target_sha256']
    with locked(PRIVATE) as current:assert hashlib.file_digest(current,'sha256').hexdigest()==current_manifest['target_sha256'],'Current private state lacks a matching verified archive'
    assert PRIVATE.resolve()==(V65/'Windows/vm/disk.img').resolve() and PRIVATE.resolve()!=MASTER.resolve()
    with locked(MASTER) as base,PRIVATE.open('r+b') as target:
        assert hashlib.file_digest(base,'sha256').hexdigest()==EXPECTED;base.seek(0);target.seek(0);shutil.copyfileobj(base,target,1<<20)
        with gzip.open(delta,'rb') as patch:
            assert patch.read(8)==MAGIC;size,block=struct.unpack('<QI',patch.read(12));assert size==PRIVATE.stat().st_size and block==BLOCK
            while header:=patch.read(12):
                at,n=struct.unpack('<QI',header);payload=patch.read(n);assert len(payload)==n;target.seek(at);target.write(payload)
        target.flush();os.fsync(target.fileno())
    with locked(PRIVATE) as target:assert hashlib.file_digest(target,'sha256').hexdigest()==manifest['target_sha256']
    save('boot/last-private-restore.json',dict(delta=str(delta),private_sha256=manifest['target_sha256'],same_private_slot=True,master_attached_to_VM=False,new_full_disk_created=False))
    print('Verified private state restored',delta.name,flush=True)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['archive','verify','reset']);a=p.parse_args();archive() if a.action=='archive' else reset_private() if a.action=='reset' else print(verify(O/'boot/private-v65.delta.gz'))
