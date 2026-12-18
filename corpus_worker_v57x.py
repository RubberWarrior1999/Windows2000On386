"""Persistent transport around the byte-identical v1 read-only semantic core."""
import contextlib,gc,hashlib,json,os,sys
from pathlib import Path
import corpus_worker_core_v57x as core

def perform(jobfile):
    job=json.loads(Path(jobfile).read_text());expected=job['contract']['engine_sources']['corpus_worker_v57x.py']
    assert hashlib.sha256(Path(core.__file__).read_bytes()).hexdigest()==expected,'Frozen semantic core changed'
    first,second=core.division.graphs,core.permutation.graphs
    try:
        with contextlib.redirect_stdout(sys.stderr):core.run(jobfile)
        if job['format'] in ['PE','NE']:
            import ssa_division_v57x as ssa
            graphs,_=core.division.graphs(job['path']);analyses=[];discoveries=[]
            for graph in graphs:
                for width in sorted({i.operands[0].size*8 for i in graph['ins'].values() if i.mnemonic in ['div','idiv'] and i.operands[0].size in [2,4]}):
                    metadata,rows=ssa.discover(graph,width);analyses.append(metadata);discoveries+=rows
            report=dict(source_sha256=job['sha256'],project_contract=job['contract'],model_sha256=hashlib.sha256(Path(ssa.__file__).read_bytes()).hexdigest(),
                status='KNOWN_ENTRY_SSA_COMPLETE' if all(a['complete'] for a in analyses) else 'SSA_BUDGET_NOT_CERTIFIED',analyses=analyses,discoveries=discoveries,
                all_indirect_entries_certified=False,integration_approved=False,CPU_costs_imported=False)
            destination=core.O/'jobs'/job['key']/'SSA.json';temporary=destination.with_suffix('.tmp');temporary.write_text(json.dumps(report,indent=2));os.replace(temporary,destination)
        return dict(ok=True,result=str(core.O/'jobs'/job['key']/'result.json'))
    except Exception as error:return dict(ok=False,error=type(error).__name__+': '+str(error))
    finally:
        core.division.graphs=first;core.permutation.graphs=second;gc.collect()

def server():
    for line in sys.stdin:
        request=json.loads(line);result=perform(request['job']);result['nonce']=request['nonce'];destination=Path(request['completion'])
        temporary=destination.with_suffix('.tmp');temporary.write_text(json.dumps(result),encoding='utf-8');os.replace(temporary,destination)
        print(json.dumps(result),flush=True)
        from search_profiles import memory
        if memory()['rss']>900*2**20:break
if __name__=='__main__':
    if sys.argv[1]=='--server':server()
    else:
        result=perform(sys.argv[1]);print(json.dumps(result));sys.exit(0 if result['ok'] else 1)
