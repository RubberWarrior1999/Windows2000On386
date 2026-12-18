"""Verified source/evidence package; shared CAS chunks are explicit dependencies."""
import gzip,hashlib,json,zipfile
from pathlib import Path
from perf_storage_v59 import R,OUT as STORE,sha,compress_trace
from retire_trials_perf_v63 import CASES
OUT=R/'reports/performance-v63'

def gzip_evidence(path,source):
    digest=hashlib.sha256();size=0
    with gzip.open(path,'rb') as f:
        while block:=f.read(1<<20):digest.update(block);size+=len(block)
    assert digest.hexdigest()==sha(source) and size==source.stat().st_size
    return dict(path=str(path),SHA256=sha(path),uncompressed_SHA256=digest.hexdigest(),uncompressed_bytes=size,unfiltered_roundtrip_verified=True)

def main():
    archive=OUT/'sources-and-results.zip';manifest=OUT/'archive-manifest.json';assert not archive.exists() and not manifest.exists()
    verification=json.loads((OUT/'verification.json').read_text());assert verification['unit_success'] and len(verification['unique_new_proof_queries'])==29
    assert json.loads((OUT/'serialization-regression.json').read_text())['passed']
    storage=json.loads((OUT/'storage-final.json').read_text());assert len(storage['retired'])==5
    dependencies=[];files=set()
    for case in CASES:
        folder=STORE/'windows'/case;assert not (folder/'vm/disk.img').exists() and (folder/'retirement-completed.json').exists()
        cas=STORE/(case+'-disk-CAS.json');record=json.loads(cas.read_text())
        dependencies.append(dict(path=str(cas),SHA256=sha(cas),disk_SHA256=record['SHA256'],disk_bytes=record['bytes'],objects=record['objects'],all_object_hashes_in_manifest=True,CAS_full_stream_verified_at_retirement=True))
        files.add(cas)
        runtime=OUT/'profile-workload' if case=='v63-profile-b1' else R/'reports'/('perf-'+case)
        for suffix,source in [('RAM',runtime/'guest-ram.bin'),('PAGEFILE',folder/'PAGEFILE.raw')]:dependencies.append(gzip_evidence(STORE/(case+'-'+suffix+'.gz'),source))
        files.update(p for p in folder.rglob('*') if p.is_file() and p.name not in ['disk.img','PAGEFILE.raw'])
        if case!='v63-profile-b1':files.update(p for p in runtime.rglob('*') if p.is_file() and p.name!='guest-ram.bin')
    fixture=OUT/'observer-calibration/run/RAM.bin';packed=STORE/'v63-observer-fixture-RAM.gz'
    if not packed.exists():compress_trace(fixture,packed)
    dependencies.append(gzip_evidence(packed,fixture))
    files.update(p for p in (R/'reports/perf-v63-profile-b1').iterdir() if p.is_file() and p.name!='guest-ram.bin')
    # Root sources include prior local imports needed to rebuild the new fixtures.
    for pattern in ['*.py','*.c','*.h','*.json','*.asm','*.ps1']:files.update(R.glob(pattern))
    excluded={'guest-ram.bin','RAM.bin','PAGEFILE.raw','sources-and-results.zip','archive-manifest.json','archive-final.json'}
    files.update(p for p in OUT.rglob('*') if p.is_file() and p.name not in excluded)
    rows=[]
    for path in sorted(files):
        assert path.is_relative_to(R) and path.is_file();rows.append(dict(path=path.relative_to(R).as_posix(),SHA256=sha(path),bytes=path.stat().st_size))
    report=dict(files=rows,external_recovery_dependencies=dependencies,shared_CAS_objects_in_zip=False,RAW_disks_in_zip=False,raw_RAM_and_PAGEFILE_in_verified_external_gzip=True,
        preserved_input_packages=verification['protected_full_hashes'],full_rebuild_toolchain_inputs_recorded_in_build_JSON=True,unmodified_external_86Box_source_and_toolchain_not_redistributed=True,production_promoted=False)
    manifest.write_text(json.dumps(report,indent=2))
    with zipfile.ZipFile(archive,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=1) as z:
        for row in rows:z.write(R/row['path'],row['path'])
        z.write(manifest,manifest.relative_to(R).as_posix())
    with zipfile.ZipFile(archive) as z:
        assert z.testzip() is None
        for row in rows:
            with z.open(row['path']) as f:assert hashlib.file_digest(f,'sha256').hexdigest()==row['SHA256']
        with z.open(manifest.relative_to(R).as_posix()) as f:assert hashlib.file_digest(f,'sha256').hexdigest()==sha(manifest)
    final=dict(archive=str(archive),SHA256=sha(archive),bytes=archive.stat().st_size,files=len(rows)+1,all_entries_roundtrip_SHA256_verified=True,manifest_SHA256=sha(manifest),external_recovery_dependencies=len(dependencies),ISO_and_selected_checkpoint_replaced=False,production_promoted=False)
    (OUT/'archive-final.json').write_text(json.dumps(final,indent=2));print('V63_ARCHIVE_VERIFIED',final['files'],final['bytes'],final['SHA256'])
if __name__=='__main__':main()
