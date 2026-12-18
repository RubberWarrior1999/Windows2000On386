import sys
from pathlib import Path
import corpus_worker_v60 as inherited
inherited.previous.worker.core.O=Path(__file__).resolve().parent/'reports/performance-v64/corpus'
if __name__=='__main__':
    inherited.previous.worker.server() if sys.argv[1]=='--server' else inherited.previous.worker.perform(sys.argv[1])
