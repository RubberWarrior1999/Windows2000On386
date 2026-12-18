from pathlib import Path
import json,sys
R=Path(__file__).resolve().parent
def load(p):
    try: return json.loads(p.read_text(encoding='utf-8-sig'))
    except UnicodeDecodeError: return json.loads(p.read_text(encoding='cp1252'))
def compact(v,depth=0):
    if isinstance(v,dict):
        return {k:compact(x,depth+1) for k,x in v.items() if k not in ('source_code_hashes','members','files','members_after','members_before','member_hashes','source_manifest','tests') and not (isinstance(x,(list,dict)) and depth>2)}
    if isinstance(v,list):
        return {'count':len(v),'sample':[compact(x,depth+1) for x in v[:2]]} if len(v)>4 else [compact(x,depth+1) for x in v]
    if isinstance(v,str) and len(v)>550:return v[:550]+'...'
    return v
mode=sys.argv[1]
if mode=='iterations':
    lo,hi=map(int,sys.argv[2:4])
    for n in range(lo,hi+1):
        patterns=[f'iteration{n}-summary.json',f'iteration{n}-iso.json',f'iteration{n}-status.json',f'iteration{n}-lfh-off.json',f'iteration{n}-portable-boot.json',f'iteration{n}-self-boot.json',f'iteration{n}-pci-inport.json']
        for name in patterns:
            p=R/'reports'/name
            if p.exists():print(name,json.dumps(compact(load(p)),ensure_ascii=True))
elif mode=='manifest':
    for n in map(int,sys.argv[2:]):
        for p in sorted((R/f'installer-v{n}').glob('*.manifest.json')):
            d=json.loads(p.read_text()); print(p.relative_to(R),json.dumps({k:compact(v) for k,v in d.items() if k!='sites'}))
            sites=d.get('sites',[]);print('SITES',len(sites),json.dumps(sites[:2]))
