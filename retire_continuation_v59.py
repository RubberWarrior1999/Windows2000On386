"""Retire only this continuation's eight verified, archived private disks."""
import json
from archive_perf_cases_v59 import CASES
from perf_storage_v59 import OUT,verify_manifest,sha
import cleanup_perf_media_v59 as cleanup

def main():
    allowed=set()
    for label in CASES:
        case=OUT/'windows'/label
        result=json.loads((case/'result.json').read_text());assert result['stopped_snapshot']
        receipt=json.loads((case/'capture-archive.json').read_text());manifest=case/'deduplicated-storage-v59.json'
        assert sha(manifest)==receipt['manifest_SHA256'] and sha(case/'result.json')==receipt['result_SHA256']
        expected=verify_manifest(manifest);disk=(case/'vm/disk.img').resolve()
        if disk.exists():assert sha(disk)==expected
        allowed.add(disk)
    assert (OUT/'windows/am386-combined-resume/VGA-FINAL-ATTESTATION.json').exists()
    original_paths=cleanup.paths
    # Other chats may create media concurrently. Their paths are never added to
    # this task's retirement set, even when they happen to be closed already.
    cleanup.paths=lambda:[p for p in original_paths() if p==cleanup.KEEP.resolve() or p in allowed]
    cleanup.main()
    report=dict(scope='Only eight named private cases of this continuation',allowed_paths=sorted(map(str,allowed)),remaining_project_images=list(map(str,original_paths())),protected_SHA256=sha(cleanup.KEEP),ISO_SHA256=sha(cleanup.ISO),other_task_media_deleted=False)
    (OUT/'continuation-retirement.json').write_text(json.dumps(report,indent=2))

if __name__=='__main__':main()
