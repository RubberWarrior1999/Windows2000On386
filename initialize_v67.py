"""Pin the recovered reference and prepare one verified sparse experimental disk."""
import ctypes as C,json,zipfile,time
from v67_common import *
from perf_storage_v59 import materialize
from qualify_reference_v67 import qualify

def main():
    initialize_storage();admit(2_400_000_000)
    archive=json.loads(ARCHIVE.read_text());assert archive['roundtrip_verified'] and archive['disk_SHA256']==REFERENCE_SHA and sha(MANIFEST)==archive['manifest_SHA256']
    check=qualify(BASE/'disk.img',REFERENCE_SHA);(OUT/'reference-gate.json').write_text(json.dumps(check,indent=2));assert check['status']=='PASS_REFERENCE_GATES'
    artifacts=[ARCHIVE,MANIFEST,Path(archive['sidecar_archive']),R/'reports/performance-v66/boot-timer200/recovery-analysis.json',R/'reports/performance-v66/boot-timer200/profile.json',R/'reports/performance-v66/original-boot/run06/native-clean-shutdown-qualified.json',R/'reports/performance-v66/original-boot/run07/native-clean-shutdown-qualified.json',R/'reports/performance-v66/original-boot/win32k-length-repair.json',R/'reports/performance-v66/private-crosslink-repair-04.json']
    record=dict(status='PINNED_EXPERIMENTAL_REFERENCE_V66',unix=time.time(),disk=str(BASE/'disk.img'),SHA256=REFERENCE_SHA,artifacts=[dict(path=str(p),SHA256=sha(p)) for p in artifacts],qualification=str(OUT/'reference-gate.json'),not_a_production_release=True,source_reference_unchanged=True)
    assert not (OUT/'reference.json').exists();(OUT/'reference.json').write_text(json.dumps(record,indent=2))
    clone=materialize(MANIFEST,WORK/'disk.img',reserve_bytes=RESERVE)
    with zipfile.ZipFile(archive['sidecar_archive']) as z:
        assert z.testzip() is None
        for row in archive['sidecars']:
            path=(WORK/row['name']).resolve();assert path.is_relative_to(WORK.resolve());raw=z.read(row['name']);assert __import__('hashlib').sha256(raw).hexdigest()==row['SHA256'];path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    target=qualify(WORK/'disk.img',REFERENCE_SHA);assert target['status']=='PASS_REFERENCE_GATES';(OUT/'working-reference-gate.json').write_text(json.dumps(target,indent=2))
    k=C.WinDLL('kernel32',use_last_error=True);k.GetFileAttributesW.argtypes=[C.c_wchar_p];k.GetFileAttributesW.restype=C.c_uint32;k.SetFileAttributesW.argtypes=[C.c_wchar_p,C.c_uint32];old=k.GetFileAttributesW(str(BASE/'disk.img'));assert old!=0xffffffff;assert k.SetFileAttributesW(str(BASE/'disk.img'),old|1)
    clone.update(source_reference_protected_readonly=True,original_reference_attributes=old,working_slot=str(WORK),only_one_new_experimental_RAW=True,reason='86Box5.2 RAW backend; one sparse private disk reused for all subsequent candidates, reference never attached')
    (OUT/'working-slot.json').write_text(json.dumps(clone,indent=2));sample('one sparse private disk verified',True);print('V67_REFERENCE_PINNED_AND_ONE_SPARSE_WORKING_SLOT_READY',flush=True)

if __name__=='__main__':main()
