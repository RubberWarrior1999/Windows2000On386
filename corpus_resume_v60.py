"""Fork v59 read-only; preserve discoveries independently of latest disposition."""
import argparse,inspect,json,shutil,sqlite3
from perf_storage_v59 import R,OUT as OLD,sha
import corpus_pipeline_v57x as pipeline
from corpus_retention_v60 import retain,counts
NEW=R/'reports/performance-v60/corpus'

def prepare():
    NEW.mkdir(parents=True,exist_ok=False)
    with sqlite3.connect('file:'+str(OLD/'corpus/pipeline.sqlite')+'?mode=ro',uri=True) as src,sqlite3.connect(NEW/'pipeline.sqlite') as dst:
        assert not src.execute("SELECT count(*) FROM jobs WHERE state='RUNNING'").fetchone()[0];src.backup(dst)
    shutil.copyfile(OLD/'corpus/inventory.json',NEW/'inventory.json');shutil.copytree(OLD/'corpus/jobs',NEW/'jobs',ignore=shutil.ignore_patterns('*.tmp','*.log'))
    (NEW/'fork.json').write_text(json.dumps(dict(source=str(OLD/'corpus'),database_SHA256=sha(OLD/'corpus/pipeline.sqlite'),source_modified=False,certificates_inherited=False),indent=2));audit()

def audit():
    totals={k:0 for k in ['divisions','division_discoveries','permutation_discoveries','SSA_discoveries']};jobs=0;unverified=[]
    for folder in (NEW/'jobs').iterdir():
        if not folder.is_dir():continue
        for name,kind in [('result.json','core'),('SSA.json','SSA')]:
            path=folder/name
            if path.exists():retain(folder,kind,json.loads(path.read_text()))
        records=[]
        for p in (folder/'retained').glob('*.json') if (folder/'retained').exists() else []:
            kind=p.name.split('-')[0];r=json.loads(p.read_text());assert sha(p)==p.stem.split('-')[1];records.append((kind,r))
        if records:
            jobs+=1
            for k,v in counts(records).items():totals[k]+=v
    report=dict(status='RETAINED_DISCOVERY_HIGH_WATER_NOT_CERTIFICATION',jobs_with_receipts=jobs,counts=totals,unique_candidate_union=False,cache_or_source_validation_replaced=False,integrations=0,scope='Per-job discovery maxima across immutable receipts. Includes inherited results, partial SSA and local discovery only; source/cache verification remains required before reuse.')
    (NEW/'retained-progress.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))

def run(seconds):
    pipeline.O=NEW;source=inspect.getsource(pipeline.main).replace("R/'corpus_worker_v57x.py'","R/'corpus_worker_v60.py'").replace('[45,180,600]','[30,90,180]')
    exec(compile(source,'v60-corpus-dispatch','exec'),pipeline.__dict__)
    with pipeline.exclusive_dispatcher():pipeline.main(seconds,1)
    audit()

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--prepare',action='store_true');ap.add_argument('--audit',action='store_true');ap.add_argument('--seconds',type=int,default=300);a=ap.parse_args()
    if a.prepare:prepare()
    elif a.audit:audit()
    else:run(a.seconds)
