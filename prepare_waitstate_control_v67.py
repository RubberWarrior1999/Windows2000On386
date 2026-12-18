"""Prepare same-binary one-variable emulator waitstate control, without a VM."""
import json
from v67_common import OUT,admit,sha


def main():
    folder=OUT/'waitstate-control'
    assert not folder.exists()
    admit(1<<20);folder.mkdir()
    parent=OUT/'prefetch-diagnostic/build.json';b=json.loads(parent.read_text())
    assert sha(b['executable'])==b['exe_sha256']
    b.update(reason_for_new_test='Run15 measured prefetch2 cold versus7 after native reset, concurrent with slower unchanged register loop. Test standard cpu_waitstates=1 only, predicting prefetch2 in both boots.',
             control_parent_build=str(parent),control_parent_build_SHA256=sha(parent),
             requested_emulator_config_delta={'Machine.cpu_waitstates':{'before_absent_default':0,'after':1}},
             emulator_binary_changed=False,OS_code_changed=False,
             causal_claim_requires_control_results=True,global_optimization_admitted=False,
             scope='Same guest executable, qualified seed and hardware profile; single standard memory waitstate setting. Not a system code optimization or new hardware certificate.')
    b.pop('expected_disk_SHA256',None)
    (folder/'build.json').write_text(json.dumps(b,indent=2))
    print('WAITSTATE_CONTROL_PREPARED_SAME_BINARY_NOT_EXECUTED',b['exe_sha256'])


if __name__=='__main__':main()
