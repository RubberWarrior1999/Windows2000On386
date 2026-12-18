"""Reuse the source-bound private launcher, with a separate case and payload."""
import inspect
import sys
from perf_storage_v59 import R, sha
import run_contracts_perf_v65 as previous


def main(trial):
    source = inspect.getsource(previous.main)
    assert source.count('guest_contracts_perf_v65.c') == 1
    source = source.replace('guest_contracts_perf_v65.c', 'guest_contracts_perf_v65_r2.c')
    source = source.replace('v65-consumer-b', 'v65r2-consumer-b')
    source = source.replace("exec(compile(code,'v65-source-bound-hidden-consumer-pilot','exec'),scope)",
        "(out/'launcher-source.py').write_text(code);exec(compile(code,'v65-source-bound-hidden-consumer-pilot','exec'),scope)")
    # A bounded 15 minute pilot; keep timeout as an explicit negative result.
    # The base launcher polls every 30 s and terminates only its owned process.
    source = source.replace("anchor=\"before=binaries(vm/'disk.img');\";", 
        "code=code.replace('range(30,1801,30)', 'range(30,901,30)').replace('elapsed==1800', 'elapsed==900');"
        "anchor=\"before=binaries(vm/'disk.img');\";")
    scope = dict(previous.__dict__, ROOT=R / 'reports/performance-v65/revision-r2')
    exec(compile(source, 'v65-r2-owned-launcher', 'exec'), scope)
    print('V65_R2_LAUNCH', trial, 'launcher_SHA256', sha(__file__), flush=True)
    scope['main'](trial)


if __name__ == '__main__':
    main(int(sys.argv[1]))
