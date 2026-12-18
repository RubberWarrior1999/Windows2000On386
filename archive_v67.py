"""CAS archive of the one stopped working disk, no additional full image."""
import hashlib,json,sys,zipfile
from v67_common import *
from perf_storage_v59 import pack,verify_manifest

def main(label):
    assert label.replace('-','').isalnum();admit(128<<20);manifest=STORE/(label+'-disk-CAS.json');assert not manifest.exists();folder=OUT/'slot-archives';folder.mkdir(exist_ok=True);sidecars=folder/(label+'-sidecars.zip');rows=[]
    with zipfile.ZipFile(sidecars,'x',zipfile.ZIP_DEFLATED) as z:
        for p in [WORK/'86box.cfg',*sorted((WORK/'nvr').glob('*'))]:
            if not p.is_file():continue
            data=p.read_bytes();name=p.relative_to(WORK).as_posix();z.writestr(name,data);rows.append(dict(name=name,SHA256=hashlib.sha256(data).hexdigest()))
    with zipfile.ZipFile(sidecars) as z:assert z.testzip() is None
    result=pack(WORK/'disk.img',STORE/'storage/objects',manifest,reserve_bytes=RESERVE);assert verify_manifest(manifest)==result['SHA256']==sha(WORK/'disk.img');record=dict(label=label,disk_SHA256=result['SHA256'],manifest=str(manifest),manifest_SHA256=sha(manifest),sidecars=str(sidecars),sidecar_SHA256=sha(sidecars),sidecar_files=rows,new_compressed_bytes=result['new_compressed_bytes'],roundtrip_verified=True,additional_full_RAW_created=False);(folder/(label+'.json')).write_text(json.dumps(record,indent=2));sample('archived '+label,True);print('V67_ARCHIVE_VERIFIED',label,result['SHA256'],flush=True)

if __name__=='__main__':main(sys.argv[1])
