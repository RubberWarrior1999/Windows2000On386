"""Fork the persistent queue; preserve all v57 reports/database and CAS objects."""
import argparse,hashlib,inspect,json,shutil,sqlite3
from pathlib import Path
import corpus_pipeline_v57x as pipeline
from investigate_boot_v58 import OUT
R=pipeline.R;OLD=pipeline.O;NEW=OUT/'corpus'
def prepare():
    NEW.mkdir(exist_ok=False)
    with sqlite3.connect('file:'+str(OLD/'pipeline.sqlite')+'?mode=ro',uri=True) as src,sqlite3.connect(NEW/'pipeline.sqlite') as dst:src.backup(dst)
    shutil.copyfile(OLD/'inventory.json',NEW/'inventory.json');(NEW/'jobs').mkdir()
    copied=0
    for folder in (OLD/'jobs').iterdir():
        if not folder.is_dir():continue
        target=NEW/'jobs'/folder.name;target.mkdir()
        for path in folder.glob('*.json'):shutil.copyfile(path,target/path.name);copied+=1
    db=sqlite3.connect(NEW/'pipeline.sqlite');before=dict(db.execute('SELECT state,count(*) FROM jobs GROUP BY state'));missing=[]
    model=hashlib.sha256((R/'ssa_division_v57x.py').read_bytes()).hexdigest()
    for key,payload,result in db.execute("SELECT k,payload,result FROM jobs WHERE state='DONE'").fetchall():
        job=json.loads(payload);ssa=NEW/'jobs'/key/'SSA.json';record=json.loads(ssa.read_text()) if ssa.exists() else {}
        if job['format'] in ['PE','NE'] and (record.get('model_sha256')!=model or record.get('status')!='KNOWN_ENTRY_SSA_COMPLETE'):
            missing.append(key);db.execute("UPDATE jobs SET state='PENDING',attempts=0 WHERE k=?",(key,))
    db.commit();after=dict(db.execute('SELECT state,count(*) FROM jobs GROUP BY state'));db.close()
    (NEW/'resume.json').write_text(json.dumps(dict(status='FORKED_WITH_EXPLICIT_SSA_BACKFILL',source_database=str(OLD/'pipeline.sqlite'),before=before,after=after,
      inherited_core_completions=before.get('DONE',0),SSA_backfill_keys=missing,copied_JSON_files=copied,SSA_model_sha256=model,
      v57_modified=False,unknown_dynamic_frequencies_not_invented=True,budgets_seconds=[30,90,180],max_workers=1,
      ranking='Inherited static priority only. No dynamic execution frequencies have been certified; prolonged cold searches remain bounded.'),indent=2))
    print('FORKED',before,'SSA backfill',len(missing),flush=True)
def run(seconds):
    pipeline.O=NEW
    source=inspect.getsource(pipeline.main).replace("R/'corpus_worker_v57x.py'","R/'corpus_worker_v58.py'").replace('[45,180,600]','[30,90,180]')
    # Keep the frozen semantic core's key. The separately hashed SSA evidence
    # remains mandatory at cache reuse; no old missing SSA result is certified.
    exec(compile(source,'v58-persistent-dispatch','exec'),pipeline.__dict__)
    with pipeline.exclusive_dispatcher():pipeline.main(seconds,1)
if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--prepare',action='store_true');ap.add_argument('--seconds',type=int,default=300);args=ap.parse_args()
    if args.prepare:prepare()
    else:run(args.seconds)
