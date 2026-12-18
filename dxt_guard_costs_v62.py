"""Fresh complete-body PIT comparison: permanent142 vs conditional128."""
import argparse,inspect
from active_helpers_v58 import R,read,sha
from contracts_v61 import OUT,put
import full_helper_costs_v61 as full
from dxt_shared_v61 import candidate
from dxt_guard_context_v62 import compact

def setup():
    inherited=full.forms
    def forms():
        items,blobs,identity=inherited();inv,h,im,iat,identity,old,seed=candidate();body=compact(iat,h['start']+0x1000,identity)
        blobs=[(at,seed if at==full.BASE+h['start'] else body if at==full.BASE+h['start']+0x1000 else raw) for at,raw in blobs]
        items=[dict(x,old_body_bytes=142,new_body_bytes=len(body),scope='Complete helper paths. Conditional stable-provider guard; no Windows domain certificate') if x['name'].startswith('DXTMSFT-') else x for x in items if x['name'].startswith('DXTMSFT-') or x['name']=='CLOCK_CONTROL']
        return items,blobs,identity
    full.forms=forms;full.OUT=OUT/'DXTMSFT/context-guard-v62';full.put=lambda name,value:put('DXTMSFT/context-guard-v62/'+name,value);full.UNROLL=1
    for name in ['run','summarize']:
        source=inspect.getsource(getattr(full,name)).replace('win2000-v61-u','win2000-v62-guard-u');exec(compile(source,'context-guard-private-'+name,'exec'),full.__dict__)

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('action',choices=['build','run','summarize']);ap.add_argument('--cpu');a=ap.parse_args();setup();full.run(a.cpu) if a.action=='run' else getattr(full,a.action)()
