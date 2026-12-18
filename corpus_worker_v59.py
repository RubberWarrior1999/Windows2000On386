"""Versioned transport; semantic and SSA cache identities remain mandatory."""
import sys,json
from pathlib import Path
import corpus_worker_v58 as previous
previous.worker.core.O=Path(__file__).resolve().parent/'reports/performance-v59/corpus'
if __name__=='__main__':
    if sys.argv[1]=='--server':previous.worker.server()
    else:
        result=previous.worker.perform(sys.argv[1]);print(json.dumps(result));sys.exit(0 if result['ok'] else 1)
