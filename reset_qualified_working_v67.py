"""Replay the qualified derived CAS in the same WORK; keep protected v66 intact."""
import sys
from pathlib import Path
from qualified_working_seed_v67 import read
import reset_working_v67 as reset

def main(previous_archive):
    path,seed=read()
    reset.MANIFEST=Path(seed['manifest']);reset.REFERENCE_SHA=seed['disk_SHA256'];reset.ARCHIVE=Path(seed['sidecar_replay'])
    reset.main(previous_archive)
    print('QUALIFIED_DERIVED_SEED_REPLAYED',path,flush=True)

if __name__=='__main__':main(sys.argv[1])
