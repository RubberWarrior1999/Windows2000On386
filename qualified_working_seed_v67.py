"""Use a derived seed only after real native confirmation; never redefine BASE."""
import json
from pathlib import Path
from v67_common import OUT,REFERENCE_SHA,sha

def read():
    path=OUT/'qualified-working-reference.json';seed=json.loads(path.read_text())
    assert seed['protected_reference_SHA256']==REFERENCE_SHA and seed['status']=='QUALIFIED_DERIVED_STORAGE_REFERENCE'
    case=Path(seed['qualifying_case']);host=json.loads((case/'result.json').read_text());cert=json.loads((case/'native-clean-shutdown-qualified.json').read_text())
    assert host['status']=='COMPLETED_NATIVE_SHUTDOWN' and host['native_shutdown'] and host['all_expected_phases_observed'] and cert['observed']
    assert sha(Path(seed['manifest']))==seed['manifest_SHA256'] and sha(Path(seed['sidecar_replay']))==seed['sidecar_replay_SHA256']
    return path,seed
