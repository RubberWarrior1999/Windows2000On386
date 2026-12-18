"""Preserve the exact negative I/O disk before any private-slot mutation."""
import json,time
from perf_storage_v59 import R,OUT as STORE,sha,pack,verify_manifest
from storage_budget_v66 import OUT,admit,sample
from reset_private_slot_v66 import SLOT
from io_patterns_v66 import inspect_disk


def main():
    admit(1_000_000_000,'large');case=OUT/'io-diagnostic/run02'
    manifest=STORE/'v66-io-run02-disk-CAS.json';assert not manifest.exists()
    started=time.monotonic();disk=inspect_disk(SLOT/'disk.img')
    (case/'post-driver-stop-disk.json').write_text(json.dumps(disk,indent=2))
    packed=pack(SLOT/'disk.img',STORE/'storage/objects',manifest,reserve_bytes=10_000_000_000)
    assert verify_manifest(manifest)==packed['SHA256']==sha(SLOT/'disk.img')
    record=dict(status='EXACT_NEGATIVE_DISK_ARCHIVED',SHA256=packed['SHA256'],manifest=str(manifest),
        manifest_SHA256=sha(manifest),roundtrip_verified=True,new_compressed_bytes=packed['new_compressed_bytes'],
        same_RAW_reusable_without_loss_of_evidence=True,Windows_clean_shutdown=False,
        host_close='WM_CLOSE timed out; driver finally used its owned-process stop path. Not clean Windows shutdown.',
        all_files_exact=disk['all_expected_files_exact'],seconds=time.monotonic()-started)
    (case/'archive-receipt.json').write_text(json.dumps(record,indent=2));sample('IO negative disk archived',full=True)
    print(json.dumps(record,indent=2),flush=True)


if __name__=='__main__':main()
