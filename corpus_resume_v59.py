"""Bounded continuation, isolated from earlier queues and Windows validation."""
import argparse,inspect,json,shutil,sqlite3,time
from perf_storage_v59 import R,OUT,sha
import corpus_pipeline_v57x as pipeline
NEW=OUT/'corpus';OLD=R/'reports/performance-v58/corpus'

def prepare():
    NEW.mkdir(exist_ok=False)
    with sqlite3.connect('file:'+str(OLD/'pipeline.sqlite')+'?mode=ro',uri=True) as src,sqlite3.connect(NEW/'pipeline.sqlite') as dst:src.backup(dst)
    shutil.copyfile(OLD/'inventory.json',NEW/'inventory.json');(NEW/'jobs').mkdir();copied=0
    for folder in (OLD/'jobs').iterdir():
        if not folder.is_dir():continue
        target=NEW/'jobs'/folder.name;target.mkdir()
        for p in folder.glob('*.json'):shutil.copyfile(p,target/p.name);copied+=1
    with sqlite3.connect(NEW/'pipeline.sqlite') as db:
        before=dict(db.execute('SELECT state,count(*) FROM jobs GROUP BY state'))
        assert not before.get('RUNNING'),'Source queue has active work; do not inherit an in-flight claim'
    (NEW/'resume.json').write_text(json.dumps(dict(source_database=str(OLD/'pipeline.sqlite'),before=before,copied_JSON_files=copied,source_read_only=True,max_workers=1,budgets_seconds=[30,90,180],dynamic_frequency_available=False,priority='Inherited static module priority; no invented dynamic profile',SSA_model_SHA256=sha(R/'ssa_division_v57x.py'),new_stack_grammar_integration=False,foreign_offsets_or_certificates_imported=False),indent=2))
    print('FORKED v58',before,flush=True)

def run(seconds):
    pipeline.O=NEW
    source=inspect.getsource(pipeline.main).replace("R/'corpus_worker_v57x.py'","R/'corpus_worker_v59.py'").replace('[45,180,600]','[30,90,180]')
    exec(compile(source,'v59-bounded-corpus-dispatch','exec'),pipeline.__dict__)
    with pipeline.exclusive_dispatcher():pipeline.main(seconds,1)

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--prepare',action='store_true');ap.add_argument('--seconds',type=int,default=300);a=ap.parse_args()
    if a.prepare:prepare()
    else:run(a.seconds)
