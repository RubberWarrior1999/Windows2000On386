"""Prioritize local windows using same-image active-helper evidence only."""
import collections
from contracts_v61 import OUT,put
from active_helpers_v58 import read,sha
from dxt_shared_v61 import candidate

def main():
    inventory,*_=candidate();helpers=collections.defaultdict(list);sites=collections.defaultdict(list)
    for h in inventory['helpers']:helpers[h['image_sha256']].append(h)
    for s in inventory['sites']:
        if s['purpose']=='atomic_compatibility':sites[s['image_sha256']].append(s)
    rows=[];foreign=0
    for path in (OUT/'DXTMSFT/permutation-corpus-v62/images').glob('*.json'):
        record=read(path)
        if record['project']!='Windows2000':foreign+=len(record['matches']);continue
        digest=record['image_sha256']
        for m in record['matches']:
            start=m['RVA'];end=start+len(bytes.fromhex(m['old']));near=[]
            for h in helpers[digest]:
                distance=max(h['start']-end,start-h['end'],0)
                if distance<=128:
                    near.append(dict(helper=h['id'],helper_start=h['start'],helper_end=h['end'],inside=h['start']<=start and end<=h['end'],distance_bytes=distance,consumers=len(h['sites']),purpose=h['purpose'],contracts=h['contracts'],remaining_references=len(h.get('references',[]))))
            adjacent=[dict(site=s['id'],RVA=s['rva'],helper=s['helper'],distance=abs(s['rva']-start),contract=s['contract_id']) for s in sites[digest] if abs(s['rva']-start)<=128]
            if near or adjacent:
                rows.append(dict(image_sha256=digest,project='Windows2000',RVA=start,old=m['old'],new=m['new'],family=m['family'],potential_bytes=m['potential_bytes'],helpers=near,atomic_sites=adjacent,proof=m.get('proof'),priority=(0 if any(h['inside'] for h in near) else 1 if near else 2),source_record=str(path),source_record_sha256=sha(path.read_bytes()),dynamic_frequency=None,whole_helper_cycles_saved=None,certified_bytes=0,integration_certificate=None))
    rows.sort(key=lambda r:(r['priority'],-max([h['consumers'] for h in r['helpers']] or [0]),-r['potential_bytes'],r['image_sha256'],r['RVA']))
    put('DXTMSFT/helper-proximity-v62.json',dict(rows=rows,summary=dict(local_windows=len(rows),inside_helper=sum(any(h['inside'] for h in r['helpers']) for r in rows),near_atomic_site=sum(bool(r['atomic_sites']) for r in rows),foreign_windows_not_given_Windows2000_contracts=foreign),scope='Same-image active inventory only. Geometric proximity is a search priority, not proof of reachability, function membership or free capacity. Identity-validation JMPs are not atomic consumer sites.',certified_bytes=0,allocation_enabled=False))
    print('Local helper opportunities:',len(rows),'inside:',sum(any(h['inside'] for h in r['helpers']) for r in rows),flush=True)

if __name__=='__main__':main()
