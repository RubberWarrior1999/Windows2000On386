"""Create a new Windows 2000 on 386 ISO with a shared GUI/CLI engine."""
from pathlib import Path
import argparse,json,sys
vendor=Path(__file__).resolve().parent/'vendor'
if vendor.is_dir():sys.path.insert(0,str(vendor))
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source',type=Path);p.add_argument('--work',type=Path);p.add_argument('--output',type=Path)
    p.add_argument('--destination',type=Path,help='Optional automatic output parent; defaults to Downloads')
    p.add_argument('--python-modules',type=Path);p.add_argument('--gui',action='store_true')
    p.add_argument('--resume-master',type=Path);p.add_argument('--list-profiles',action='store_true')
    p.add_argument('--result-json',type=Path);p.add_argument('--self-test-report',type=Path)
    p.add_argument('--reserve-gib',type=float,default=10);p.add_argument('--max-new-gib',type=float,default=4)
    a=p.parse_args();app=Path(__file__).resolve().parent
    if a.python_modules:sys.path.insert(0,str(a.python_modules.resolve(strict=True)))
    if a.self_test_report:
        from w2k386.portable_check import run
        return run(app,a.self_test_report)
    if a.gui:
        from w2k386.gui import start
        start(app,vars(a));return 0
    if a.list_profiles:
        info=json.loads((app/'profiles/w2k386.json').read_text(encoding='utf8'))
        result={k:info[k] for k in ['id','display_name','sources','validation']}
        if a.result_json:a.result_json.write_text(json.dumps(result,indent=2),encoding='utf8')
        print(json.dumps(result,indent=2));return 0
    from w2k386.engine import Builder,resume_master
    if a.resume_master:
        if not a.output:p.error('--output is required')
        state=resume_master(app,a.resume_master,a.output,reserve_gib=a.reserve_gib)
    else:
        if not a.source:p.error('--source is required')
        if a.work is None and a.output is None:
            from w2k386.automatic import run_automatic
            state=run_automatic(app,a.source,destination=a.destination,reserve_gib=a.reserve_gib,max_new_gib=a.max_new_gib)
        else:
            if not all([a.work,a.output]):p.error('Use both --work and --output, or neither for automatic paths')
            state=Builder(app,a.source,a.work,a.output,reserve_gib=a.reserve_gib,max_new_gib=a.max_new_gib).run()
    if a.result_json:a.result_json.write_text(json.dumps(state,indent=2),encoding='utf8')
    print(json.dumps(state,indent=2));return 0
if __name__=='__main__':
    try:raise SystemExit(main())
    except (ValueError,OSError,RuntimeError,ImportError) as e:
        print(type(e).__name__+': '+str(e),file=sys.stderr);raise SystemExit(1)

