"""Retain successful core before entering the separately budgeted SSA stage."""
import json,sys
from pathlib import Path
import corpus_worker_v58 as previous
from corpus_retention_v60 import retain
previous.worker.core.O=Path(__file__).resolve().parent/'reports/performance-v60/corpus'
run_core=previous.worker.core.run
def preserved(jobfile):
    run_core(jobfile);job=json.loads(Path(jobfile).read_text());folder=previous.worker.core.O/'jobs'/job['key'];retain(folder,'core',json.loads((folder/'result.json').read_text()))
previous.worker.core.run=preserved
perform=previous.worker.perform
def preserved_perform(jobfile):
    result=perform(jobfile)
    if result.get('ok'):
        job=json.loads(Path(jobfile).read_text());folder=previous.worker.core.O/'jobs'/job['key'];ssa=folder/'SSA.json'
        if ssa.exists():retain(folder,'SSA',json.loads(ssa.read_text()))
    return result
previous.worker.perform=preserved_perform
if __name__=='__main__':
    if sys.argv[1]=='--server':previous.worker.server()
    else:print(json.dumps(previous.worker.perform(sys.argv[1])))
