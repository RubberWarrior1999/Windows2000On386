import argparse,inspect
import corpus_resume_v60 as previous
from perf_storage_v59 import R
previous.OLD=R/'reports/performance-v60';previous.NEW=R/'reports/performance-v61/corpus'
source=inspect.getsource(previous.run).replace('corpus_worker_v60.py','corpus_worker_perf_v61.py');exec(compile(source,'v61-retained-corpus-dispatch','exec'),previous.__dict__)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--prepare',action='store_true');p.add_argument('--seconds',type=int,default=180);a=p.parse_args()
    if a.prepare:previous.prepare()
    else:previous.run(a.seconds)
