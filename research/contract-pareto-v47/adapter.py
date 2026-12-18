"""Experimental contract Pareto adapter. No old engine or binary is rewritten."""
from pathlib import Path
import sys,json
DEPENDENCY=Path('C:\\Users\\user\\Downloads\\xp386-port\\arithmetic-tools\\python')
sys.path.insert(0,str(DEPENDENCY))
import contract_pareto_v47 as contracts
import pareto_adapters_v47 as adapters

def bind(engine,context=None):
    return adapters.install(engine,context)

def apply(request):
    mode=request['format']
    if mode=='canonical':return contracts.frontier(request['rows'])
    if mode=='estimated':return adapters.estimated(request['rows'],request['CPU'],request.get('context'))
    if mode=='hybrid':return adapters.hybrid(request['rows'],request['CPU'],request['measurements'])
    if mode=='points':return adapters.points(request['rows'],request.get('cost','cycles'),request.get('tolerance',0))
    raise ValueError('Unknown Pareto adapter format')

if __name__=='__main__':
    request=json.loads(Path(sys.argv[1]).read_text(encoding='utf-8'))
    result=apply(request)
    destination=Path(sys.argv[2])
    with destination.open('x',encoding='utf-8') as stream:json.dump(result,stream,indent=2)
