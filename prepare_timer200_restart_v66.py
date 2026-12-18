"""Continue from the exact conserved native-stop disk; no guest writes."""
import json
from perf_storage_v59 import sha
from storage_budget_v66 import OUT
from reset_private_slot_v66 import SLOT

def main():
    root=OUT/'original-boot';profile=OUT/'boot-timer200';assert json.loads((profile/'analysis-partial.json').read_text())['status']=='TIMER200_COLD_DESKTOP_NATIVE_STOP_PASS_WARM_VALIDATION_PENDING';archive=json.loads((OUT/'slot-archives/v66-timer200-cold-native-stop.json').read_text());assert archive['roundtrip_verified'] and sha(SLOT/'disk.img')==archive['disk_SHA256'];build=json.loads((profile/'build.json').read_text());build.update(expected_disk_SHA256=archive['disk_SHA256'],parent_archive=archive['label'],required_checkpoints=[2,3],wall_budget_seconds=5400,no_guest_payload_or_data_rewritten_by_host=True);(profile/'build-restart.json').write_text(json.dumps(build,indent=2));(root/'build.json').write_text(json.dumps(build,indent=2));print('TIMER200_NATIVE_RESTART_CAMPAIGN_READY_NO_GUEST_WRITES',flush=True)

if __name__=='__main__':main()
