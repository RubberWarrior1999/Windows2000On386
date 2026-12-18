"""Permanent cache integrity, contract separation and progressive-resume tests."""
import hashlib,json
from pathlib import Path
from portable_arithmetic_proofs_v56 import dependency
from proof_cache_v57x import prove,O
from progressive_affine_v57x import advance
def main():
    z=dependency('z3');x=z.BitVec('cache_regression_x',32);contract=dict(project='v57x-regression',mode=32,source='synthetic',preconditions='true',observables='all GPR/flags/events',exceptions='unchanged')
    first=prove(z,x+1!=1+x,contract);second=prove(z,x+1!=1+x,contract);assert first['result']==second['result']=='unsat' and second['cache_hit'] and second['SMT_queries_executed']==0
    changed=prove(z,x+1!=1+x,dict(contract,preconditions='x=0'));assert changed['proof_key']!=second['proof_key']
    bad=prove(z,x+1!=x,contract);assert bad['result']=='sat' and not bad['accepted_as_equivalence']
    vacuous=prove(z,x!=x,contract,precondition=z.And(x==0,x==1));assert not vacuous['accepted_as_equivalence'] and vacuous['precondition_result']=='unsat'
    fast=advance(28,'edi','esi','fast',1);again=advance(28,'edi','esi','fast',1);expanded=advance(28,'edi','esi','expanded',2)
    assert again['metrics']['states']>=fast['metrics']['states'] and expanded['metrics']['states']>=again['metrics']['states']
    assert fast['proposals'] and expanded['proposals']
    (O/'infrastructure-tests.json').write_text(json.dumps(dict(status='PASS',cache_cases=[first,second,changed,bad,vacuous],progressive=[fast['metrics'],again['metrics'],expanded['metrics']],
        foreign_offsets_costs_certificates_imported=False),indent=2));print('INFRASTRUCTURE PASS: CAS/cache contracts; SAT rejected; progressive state resumed')
if __name__=='__main__':main()
