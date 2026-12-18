"""Archive only closed private cases from this continuation, with shared CAS."""
import json,sys
from perf_storage_v59 import OUT,R,pack,verify_manifest,sha,compress_trace
CASES=['am386-combined-resume','dx2-sp3g-f1-resume','dx2-sp3g-cold-drive-initialized','dx2-sp3g-setup-bios-save','dx2-4dps-observe-registers','dx2-4dps-observe-ports','dx2-4dps-observe-ports-r2','dx2-4dps-observe-ports-r3']

def main(labels):
    for label in labels:
        assert label in CASES
        case=OUT/'windows'/label;result=case/'result.json';assert result.exists() and json.loads(result.read_text())['stopped_snapshot']
        if label=='am386-combined-resume':assert (case/'VGA-FINAL-ATTESTATION.json').exists()
        manifest=case/'deduplicated-storage-v59.json'
        if manifest.exists():verify_manifest(manifest)
        else:pack(case/'vm/disk.img',OUT/'storage/objects',manifest)
        receipt=case/'capture-archive.json'
        if not receipt.exists():
            runtime=R/'reports'/('perf-v59-'+label);archive=case/'guest-ram.bin.gz'
            trace=compress_trace(runtime/'guest-ram.bin',archive)
            report=dict(label=label,manifest_SHA256=sha(manifest),result_SHA256=sha(result),raw_result_SHA256=sha(runtime/'result.json'),RAM_archive=trace,disk_archive_full_stream_verified=True,raw_disk_retirement_allowed=True)
            receipt.write_text(json.dumps(report,indent=2))
        print('ARCHIVED CLOSED CASE',label,flush=True)

if __name__=='__main__':main(sys.argv[1:])
