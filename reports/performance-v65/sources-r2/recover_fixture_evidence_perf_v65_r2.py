"""Apply the source-qualified RAM/pagefile reader to independent r2 cases."""
import inspect
import sys
from perf_storage_v59 import R
import recover_fixture_evidence_perf_v65 as previous


def main(trial):
    source = inspect.getsource(previous.main).replace('v65-consumer-b','v65r2-consumer-b')
    scope = dict(previous.__dict__, O=R/'reports/performance-v65/revision-r2')
    exec(compile(source,'v65-r2-owned-evidence-recovery','exec'),scope)
    scope['main'](trial)


if __name__ == '__main__': main(int(sys.argv[1]))
