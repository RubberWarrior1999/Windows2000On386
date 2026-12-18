"""Focused XADD follow-up. Compare two reductions and direct tradeoff."""
from hotpit_r2 import *
def safer():
    orig=ld(D/'hot-pairs.json')['pairs'][0];safe=ld(D/'conservative.json')['q']
    rows=[]
    for first,second,label in [('O','S','old-safe'),('F','S','fast-safe')]:
        for mode in ('AA','BB','AB','BA','edge-AB','edge-BA'):
            a,b=mode[-2:];blobs={'O':orig['old'],'S':safe['new'],'F':orig['new']};ops={'A':blobs[first],'B':blobs[second]}
            rows.append(dict(family=label+'-'+mode,site_RVA=orig['site_RVA'],helper_RVA=orig['helper_RVA'],return_RVA=orig['return_RVA'],old=ops[a],new=ops[b],initial=1 if 'edge' in mode else 2))
    return rows
source=inspect.getsource(program).replace('rows[0],rows[6]','rows[0]').replace('==96','==192').replace('len(storage)==4','len(storage)==3')
env=dict(globals());exec(compile(source,'XADD-only','exec'),env)
pit.cases=safer;pit.program=env['program'];pit.root=D/'pit-conservative';pit.runtime=pit.root/'reports';pit.N=400
pit.cpu={'am386-dx40':pit.cpu['am386-dx40']}
if sys.argv[1]=='build':
    pit.build();p=pit.root/'design.json';j=ld(p);j.update(scope='XADD only, entire helper, O=271 F=264 S=266, AB and BA with AA BB. Same thresholds and inputs as hot-pit-r2.',source_sha=sha(Path(__file__).read_bytes()));p.write_text(json.dumps(j,indent=2))
else:pit.run('am386-dx40')
