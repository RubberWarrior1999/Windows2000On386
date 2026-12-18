import argparse,inspect
import corpus_resume_v60 as previous
from perf_storage_v59 import R
previous.OLD=R/'reports/performance-v63';previous.NEW=R/'reports/performance-v64/corpus'
source=inspect.getsource(previous.run).replace('corpus_worker_v60.py','corpus_worker_perf_v64.py');exec(compile(source,'v64-bounded-corpus-dispatch','exec'),previous.__dict__)
if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--prepare',action='store_true');a.add_argument('--seconds',type=int,default=90);p=a.parse_args();previous.prepare() if p.prepare else previous.run(p.seconds)
