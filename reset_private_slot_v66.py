"""Reset one existing, archived private slot in place; never create another RAW."""
import ctypes as C
from ctypes import wintypes as W
import hashlib
import json
import msvcrt
import os
from pathlib import Path
import shutil
import zipfile
import sys
from perf_storage_v59 import R,OUT as STORE,sha,verify_manifest,locked_read,sparse,allocation
from cleanup_media_perf_v62 import load_plan,STAGE,KEEP,KEEP_SHA
from storage_budget_v66 import OUT,admit,sample

SLOT=STORE/'windows/v65r2-consumer-b2/vm'


def main(revision=1):
    assert revision in (1,2,3,4)
    admit(64<<20,'large')
    path=(SLOT/'disk.img').resolve();source=KEEP.resolve()
    assert path.is_relative_to((STORE/'windows/v65r2-consumer-b2').resolve()) and path!=source
    assert path.exists() and source.exists() and not os.path.samefile(path,source)
    names={1:'v65r2-consumer-b2-disk-CAS.json',2:'v66-persistence-boot-failure-disk-CAS.json',3:'v66-msvcrt-r2-run02-disk-CAS.json',4:'v66-io-control-run03-disk-CAS.json'}
    previous=STORE/names[revision];expected=verify_manifest(previous)
    assert sha(path)==expected,'Private slot changed: archive it before resetting'
    plan=load_plan();checkpoint=next(x for x in plan['disks'] if x['case']=='v62-native-resume')
    sidecars=[]
    with zipfile.ZipFile(STAGE/'vm-sidecars.zip') as archive:
        for row in checkpoint['sidecars']:
            rel=Path(row['archive_name']).relative_to('v62-native-resume')
            target=(SLOT/rel).resolve();assert target.is_relative_to(SLOT.resolve()) and target!=path
            raw=archive.read(row['archive_name']);assert hashlib.sha256(raw).hexdigest()==row['SHA256']
            sidecars.append((target,raw))
    record=dict(slot=str(path),previous_SHA256=expected,previous_manifest=str(previous),
        previous_manifest_SHA256=sha(previous),previous_stream_CAS_fully_verified=True,
        source=str(source),source_expected_SHA256=KEEP_SHA,new_RAW_created=False,
        protected_source_modified=False,status='PREPARED_IN_PLACE_RESET')
    journal=OUT/('private-slot-reset.json' if revision==1 else f'private-slot-reset-{revision:02d}.json');assert not journal.exists();journal.write_text(json.dumps(record,indent=2))
    k=C.WinDLL('kernel32',use_last_error=True)
    k.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE];k.CreateFileW.restype=W.HANDLE
    handle=k.CreateFileW(str(path),0xc0000000,0,None,3,0,None)
    assert handle not in [None,C.c_void_p(-1).value],C.get_last_error()
    fd=msvcrt.open_osfhandle(handle,os.O_RDWR|os.O_BINARY)
    with locked_read(source) as src,os.fdopen(fd,'r+b') as target:
        assert hashlib.file_digest(src,'sha256').hexdigest()==KEEP_SHA
        src.seek(0);target.truncate(0);sparse(target);digest=hashlib.sha256();count=0
        while raw:=src.read(1<<20):
            digest.update(raw);count+=len(raw)
            if raw.strip(b'\0'):target.write(raw)
            else:target.seek(len(raw),1)
            if count%(64<<20)==0:assert shutil.disk_usage(R).free>=10_000_000_000,'10GB_RESERVE'
        target.truncate(count);target.flush();os.fsync(target.fileno())
        assert digest.hexdigest()==KEEP_SHA
        target.seek(0);assert hashlib.file_digest(target,'sha256').hexdigest()==KEEP_SHA
    for target,raw in sidecars:
        target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
    record.update(status='RESET_VERIFIED',source_SHA256=KEEP_SHA,target_SHA256=sha(path),
                  allocated_bytes=allocation(path),sidecars={str(p.relative_to(SLOT)):sha(p) for p,_ in sidecars})
    journal.write_text(json.dumps(record,indent=2))
    (SLOT/'SLOT-REUSED-V66.json').write_text(json.dumps(record,indent=2))
    sample('one private slot reset in place');print('V66_SLOT_RESET_VERIFIED',record['allocated_bytes'],flush=True)


if __name__=='__main__':main(int(sys.argv[1]) if len(sys.argv)>1 else 1)
