"""Reuse the verified I/O executable; no new binary or disk for CPU smoke tests."""
import json
from perf_storage_v59 import R,sha
from storage_budget_v66 import OUT,admit
from run_contracts_perf_v65_r2 import PROFILES


def main():
    admit(4<<20,'small');source=OUT/'io-persistence-r4';build=json.loads((source/'build.json').read_text())
    assert sha(source/'probe.exe')==build['exe_sha256']
    for profile in ['dx2','dx4','am5x86-133','am5x86-160']:
        out=OUT/('cpu-smoke-'+profile);out.mkdir(exist_ok=False);item=dict(build)
        machine,family,hz,multi,fpu=PROFILES[profile]
        item.update(cpu_profile=profile,guest_RAM_bytes=128<<20,expected_checkpoint_phases=[3],
            expected_CPU=dict(family=family,hz=hz,multiplier=multi),
            source_build_SHA256=sha(source/'build.json'),source_binary_referenced_without_copy=True,
            qualification='Windows boot,48 preserved files,clean native shutdown; no CPU performance measurement',
            experimental_physical_hardware_certified=False)
        (out/'build.json').write_text(json.dumps(item,indent=2))
    print('CPU_SMOKE_RECIPES_PREPARED_NO_VM_STARTED',flush=True)


if __name__=='__main__':main()
