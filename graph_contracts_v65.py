from dxt_v65 import *
from contract_library_v64 import ProofCache
from contract_graph_v65 import bottlenecks,dominators,compose
def main():
    z=dependency('z3');cache=ProofCache(O/'graph/SMT',z);prior=read(V64/'domains/contracts.json');graph=bottlenecks(prior['obligations'])
    x=z.BitVec('x',32);tests=[]
    for name,domain,post,pre,difference,expected in [('valid-normal-chain',z.BoolVal(True),x==x,x==x,x+1!=1+x,True),('missing-bridge',z.BoolVal(True),z.BoolVal(True),x==0,z.BoolVal(False),False),('vacuous-entry',z.And(x==0,x!=0),z.BoolVal(True),z.BoolVal(True),z.BoolVal(False),False)]:
        proof=compose(cache,domain,post,pre,difference,dict(name=name,scope='synthetic graph regression'));assert proof['closed']==expected;tests.append(dict(name=name,proof=proof))
    cfg={'entry':['a','b'],'a':['join'],'b':['join'],'join':['exit'],'exit':[]};dom=dominators(cfg,'entry');assert dom['join']==['entry','join'] and dom['exit']==['entry','exit','join']
    save('graph/composition.json',dict(DXT_graph=graph,synthetic_composition_regressions=tests,dominance_regression=dom,DXT_complete_contracts_closed=0,scope='Priorities and conditional bridge checks; SCC and dominance do not establish Windows applicability'))
    print('Contract graph tests passed')
if __name__=='__main__':main()
