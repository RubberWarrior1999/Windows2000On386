"""Continue retained corpus evidence in a new revision namespace."""
import sys
from pathlib import Path
import corpus_worker_v60 as inherited
inherited.previous.worker.core.O=Path(__file__).resolve().parent/'reports/performance-v61/corpus'
if __name__=='__main__':
    if sys.argv[1]=='--server':inherited.previous.worker.server()
    else:inherited.previous.worker.perform(sys.argv[1])
