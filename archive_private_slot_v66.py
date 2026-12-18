"""Archive one exact reused slot and its small sidecars; never copy a full RAW."""
import hashlib,json,re,sys,time,zipfile
from perf_storage_v59 import R,OUT as STORE,sha,pack,verify_manifest
from storage_budget_v66 import OUT,admit,sample
from reset_private_slot_v66 import SLOT


def main(label):
    assert re.fullmatch('v66-[a-z0-9-]+',label);admit(1_000_000_000,'large')
    manifest=STORE/(label+'-disk-CAS.json');assert not manifest.exists()
    out=OUT/'slot-archives';out.mkdir(exist_ok=True);archive=out/(label+'-sidecars.zip')
    rows=[]
    existed=archive.exists()
    with zipfile.ZipFile(archive,'r' if existed else 'x',compression=zipfile.ZIP_DEFLATED) as z:
        for path in [SLOT/'86box.cfg',*sorted((SLOT/'nvr').glob('*'))]:
            if not path.is_file():continue
            raw=path.read_bytes();name=path.relative_to(SLOT).as_posix()
            if existed:assert z.read(name)==raw,'Previous archive differs; do not overwrite'
            else:z.writestr(name,raw)
            rows.append(dict(name=name,SHA256=hashlib.sha256(raw).hexdigest()))
    with zipfile.ZipFile(archive) as z:
        assert z.testzip() is None
        for row in rows:assert hashlib.sha256(z.read(row['name'])).hexdigest()==row['SHA256']
    result=pack(SLOT/'disk.img',STORE/'storage/objects',manifest,reserve_bytes=10_000_000_000)
    assert verify_manifest(manifest)==result['SHA256']==sha(SLOT/'disk.img')
    record=dict(label=label,manifest=str(manifest),manifest_SHA256=sha(manifest),disk_SHA256=result['SHA256'],
        new_compressed_bytes=result['new_compressed_bytes'],sidecar_archive=str(archive),sidecar_archive_SHA256=sha(archive),
        sidecars=rows,roundtrip_verified=True,full_RAW_copy_created=False)
    (out/(label+'.json')).write_text(json.dumps(record,indent=2));sample('private slot '+label+' archived',full=True)
    print(json.dumps(record,indent=2),flush=True)


if __name__=='__main__':main(sys.argv[1])
