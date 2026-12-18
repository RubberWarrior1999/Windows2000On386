"""Measure the exact encoding found near three local active atomic sites."""
import argparse,inspect
import dxt_permutation_costs_v61 as benchmark
from contracts_v61 import OUT,put
from active_helpers_v58 import read,sha
from diagnostic_costs_v57 import profiles

def setup():
    benchmark.FORMS=[('near-atomic-EAX-EDI-ECX','8bcf8bf88bc1','9789c1'),('CLOCK_CONTROL','89d083c00183e80131d031d039f1','89d083c00183e80131d031d039f1')]
    benchmark.DIR=OUT/'DXTMSFT/near-atomic-PIT-v62';benchmark.put=lambda name,value:put(name.replace('DXTMSFT/permutation-PIT/','DXTMSFT/near-atomic-PIT-v62/'),value)
    for name in ['build','run','analyze']:
        source=inspect.getsource(getattr(benchmark,name)).replace('win2000-v61-permutation-','win2000-v62-near-atomic-').replace('EDX is redefined to zero before the endpoint in MOV-temp-redefined; not assumed dead elsewhere','ECX temporary output is preserved; exact original 8B encodings retained')
        exec(compile(source,'v62-near-atomic-'+name,'exec'),benchmark.__dict__)

def bind():
    source=OUT/'DXTMSFT/helper-proximity-v62.json';rows=[x for x in read(source)['rows'] if x['priority']>0 and x['old']=='8bcf8bf88bc1' and x['new']=='9789c1'];assert len(rows)==3
    put('DXTMSFT/near-atomic-PIT-v62/source-bindings.json',dict(windows=rows,source_sha256=sha(source.read_bytes()),scope='Exact bytes measured as isolated whole windows; geometric proximity does not certify execution, relocation or a trampoline removal. No whole-helper saving is inferred.',integration_certificate=None))

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('action',choices=['build','run','analyze']);ap.add_argument('--cpu',choices=[p['name'] for p in profiles()]);a=ap.parse_args();setup()
    if a.action=='run':
        assert a.cpu and (benchmark.DIR/'rom'/a.cpu/'86box.cfg').is_file();benchmark.run(a.cpu)
    else:
        getattr(benchmark,a.action)()
        if a.action=='build':bind()
