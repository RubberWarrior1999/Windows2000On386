"""Coprime trip count: check 16-bit PIT alias and dependence on length."""
from hotmeasure import *
pit.root=D/'hot-scale173';pit.runtime=pit.root/'reports';pit.N=173
if sys.argv[1]=='build':
    pit.build();p=pit.root/'design.json';j=ld(p);j.update(scope=scope+' Length 173 vs 400 to challenge timer wrapping. Compare raw ticks scaled to 400 within 2% per cell, and joint threshold for cycle medians.',scale_sha=sha(Path(__file__).read_bytes()));p.write_text(json.dumps(j,indent=2))
elif sys.argv[1]=='compare':
    baseline=ld(D/'hot-timing.json');result=[]
    for ref in baseline:
        new=analyze(ref['name'])
        deviations=[abs(t*400/(u*173)-1) for k in ref['rows'] for t,u in zip(new['rows'][k]['ticks'],ref['rows'][k]['ticks'])]
        Delta={k:max(abs(x-y) for x,y in zip(q['medians'],ref['summary'][k]['medians'])) for k,q in new['summary'].items()}
        consistent=all(val<=new['summary'][k]['threshold']+ref['summary'][k]['threshold'] for k,val in Delta.items())
        result.append(dict(data=new,max_ratio_error=max(deviations),medians_delta=Delta,agree=consistent and max(deviations)<0.02))
    with (D/'scale.json').open('x') as f:json.dump(result,f,indent=2)
    print([(x['max_ratio_error'],x['agree']) for x in result])
else:pit.run(sys.argv[1])
