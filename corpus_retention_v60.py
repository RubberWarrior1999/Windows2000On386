"""Append-only, hash-addressed discovery receipts; timeouts are not discoveries."""
import hashlib,json,os
from pathlib import Path

def retain(folder,kind,record):
    if kind=='core' and record.get('status')!='READ_ONLY_SCAN_COMPLETE':return None
    if kind=='SSA' and record.get('status') not in ['KNOWN_ENTRY_SSA_COMPLETE','SSA_BUDGET_NOT_CERTIFIED']:return None
    data=json.dumps(record,sort_keys=True,separators=(',',':')).encode();digest=hashlib.sha256(data).hexdigest();dest=Path(folder)/'retained';dest.mkdir(exist_ok=True)
    path=dest/(kind+'-'+digest+'.json')
    if not path.exists():
        with path.open('xb') as f:f.write(data)
    assert path.read_bytes()==data
    return digest

def counts(records):
    # Each list belongs to one immutable project/source/contract key. Maxima
    # are discovery high-water marks, never unique candidate union or proof.
    out={k:0 for k in ['divisions','division_discoveries','permutation_discoveries','SSA_discoveries']}
    for kind,r in records:
        if kind=='core' and r.get('status')=='READ_ONLY_SCAN_COMPLETE':
            for k in ['divisions','division_discoveries','permutation_discoveries']:out[k]=max(out[k],r.get(k,0))
        if kind=='SSA' and r.get('status') in ['KNOWN_ENTRY_SSA_COMPLETE','SSA_BUDGET_NOT_CERTIFIED']:out['SSA_discoveries']=max(out['SSA_discoveries'],len(r.get('discoveries',[])))
    return out
