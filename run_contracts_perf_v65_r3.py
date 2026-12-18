"""Independent r3 cold boot using the same original checkpoint and emulator."""
import inspect
import sys
import run_contracts_perf_v65_r2 as previous


def main(trial):
    source=inspect.getsource(previous.main)
    source=source.replace('guest_contracts_perf_v65_r2.c','guest_contracts_perf_v65_r3.c')
    source=source.replace('v65r2-consumer-b','v65r3-consumer-b').replace('revision-r2','revision-r3')
    source=source.replace("'range(30,901,30)'","'range(30,1801,30)'")
    source=source.replace("'elapsed==900'","'elapsed==1800'")
    scope=dict(previous.__dict__);exec(compile(source,'v65-r3-owned-launcher','exec'),scope)
    scope['main'](trial,'am386')


if __name__=='__main__':main(int(sys.argv[1]))
