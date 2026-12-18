"""Fork the current v62 queue once, then resume only v63 immutable receipts."""
import argparse
import inspect
import corpus_resume_v60 as previous
from perf_storage_v59 import R
previous.OLD=R/'reports/performance-v62'
previous.NEW=R/'reports/performance-v63/corpus'
source=inspect.getsource(previous.run).replace('corpus_worker_v60.py','corpus_worker_perf_v63.py')
exec(compile(source,'v63-retained-corpus-dispatch','exec'),previous.__dict__)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--prepare',action='store_true');p.add_argument('--audit',action='store_true');p.add_argument('--seconds',type=int,default=180);a=p.parse_args()
    if a.prepare:previous.prepare()
    elif a.audit:previous.audit()
    else:previous.run(a.seconds)
