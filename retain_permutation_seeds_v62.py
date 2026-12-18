"""Retain measured alternatives with their domain; never transfer integration."""
from pathlib import Path
from active_helpers_v58 import read,sha
from contracts_v61 import OUT,put

def measured_rows(source):
    costs=read(source);rows=[]
    assert costs['profile160_calibrated']
    proofs={p['family']:p['proof'] for p in read(source.parent/'pairs.json')['rows']}
    for item in costs['rows']:
        if item['family']=='CLOCK_CONTROL':continue
        low,high=item['interval'];original=item['original_bytes'];replacement=item['new_bytes']
        # A noisy median is not sufficient to evict the original from Pareto.
        dominance='unresolved_or_tradeoff'
        if replacement<=original and low>0:dominance='replacement_measured_dominates_original_in_this_model'
        elif replacement>=original and high<0:dominance='original_measured_dominates_replacement_in_this_model'
        for kind,raw,size in [('original',item['old'],original),('alternative',item['new'],replacement)]:
            rows.append(dict(id=sha((item['CPU']+'|'+raw+'|'+item['family']).encode()),family=item['family'],CPU=item['CPU'],kind=kind,hex=raw,size=size,permanent=True,outside_new_candidate_budget=True,contract=dict(mode='USE32',all_GPR=True,flags='preserved',temporary_output='retained',memory='none',entry_and_code_observers='not certified'),proof=proofs[item['family']],measured_cycles=item['old_cycles'] if kind=='original' else item['new_cycles'],estimate_cycles=None,pair_saving_interval=item['interval'],pair_dominance=dominance,measurement_scope=costs['measurement'],measurement_source=str(source),measurement_sha256=sha(source.read_bytes()),integration_certificate=None))
    return rows

def main():
    root=OUT/'DXTMSFT';rows=[]
    for name in ['joint-permutation-PIT-v62','near-atomic-PIT-v62']:
        source=root/name/'results.json'
        if source.exists():rows.extend(measured_rows(source))
    path=root/'permanent-permutation-seeds-v62.json'
    previous=read(path)['seeds'] if path.exists() else []
    by_id={r['id']:r for r in previous}
    for r in rows:by_id[r['id']]=r
    assert {r['id'] for r in previous}<=set(by_id)
    put('DXTMSFT/permanent-permutation-seeds-v62.json',dict(seeds=list(by_id.values()),previous_seeds_preserved=True,new_candidate_budget_charge=0,permanent_DXT_142=str(root/'permanent-seed.json'),contextual_guard_128=str(root/'context-guard-v62/proofs.json'),domain_rule='The 128-byte guard requires stable mapped signature bytes. It cannot evict the 142-byte seed under its less restrictive domain.',certified_bytes=0))
    print('Permanent permutation seeds:',len(by_id),'new-candidate budget charge: 0',flush=True)

if __name__=='__main__':main()
