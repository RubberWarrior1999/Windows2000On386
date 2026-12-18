import inspect,json,sys
from perf_storage_v59 import R,sha
from recover_windows_v57x import NT4
import constant_costs_v56 as c
ROOT=R/'reports/performance-v62/PIT-exact'
def pairs():
    rows=[]
    for site in json.loads((ROOT.parent/'exact-encoding.json').read_text())['sites']:
        for n,alt in enumerate(site['exact_length_alternatives']):
            rows.append(dict(id=len(rows),family='EXACT-'+site['module']+'-'+hex(site['RVA'])+'-'+str(n),old=site['original'],new=alt['new'],original_bytes=len(bytes.fromhex(site['original'])),new_bytes=len(bytes.fromhex(alt['new'])),source_SHA256=site['SHA256'],source_RVA=site['RVA'],dead_EFLAGS_mask=0,contract='All GPRs and six flags at same window endpoint; internal entries unresolved',production_promoted=False))
    control='8bc203c22bc2';rows.append(dict(id=len(rows),family='CLOCK_CONTROL',old=control,new=control,original_bytes=6,new_bytes=6,dead_EFLAGS_mask=0,production_promoted=False));assert len(rows)<=8
    return rows
def configure():
    c.OUT=ROOT;c.pairs=pairs;c.UNROLL=1;c.ITERATIONS=1000
    for name in ['run','summarize']:
        source=inspect.getsource(getattr(c,name)).replace('win2000-constant-v56-costs-','perf-v62-exact-');exec(compile(source,'v62-exact-PIT-'+name,'exec'),c.__dict__)
    return c
if __name__=='__main__':
    m=configure();action=sys.argv[1]
    if action=='build':
        assert not ROOT.exists();m.build();(ROOT/'contract.json').write_text(json.dumps(dict(Ring=0,IF=0,fixed_seeds=True,full_helpers=False,Windows_performance=False,emulator_SHA256=sha(NT4/'emulator52/86Box.exe'),source_SHA256=sha(__file__)),indent=2))
    elif action=='summarize':m.summarize()
    else:m.run(action)
