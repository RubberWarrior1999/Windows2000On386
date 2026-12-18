"""Rediscover source-bound pilots with early proofs; do not double-count sites."""
import json
from perf_storage_v59 import R,sha
import synth_x86_perf_v61 as e
from search_priority_perf_v62 import install
from semantic_cache_perf_v62 import Cache
OUT=R/'reports/performance-v62';e.OUT=OUT
def main():
    install();folder=OUT/'priority-pilots';folder.mkdir(exist_ok=False);inventory={x['module']:x for x in json.loads((OUT/'active-inventory.json').read_text())['images']};sites=[]
    for p in (OUT/'active-synthesis').glob('*.json'):
        for s in json.loads(p.read_text())['sites']:
            if s['unconditional']:sites.append(dict(module=s['module'],SHA256=s['image_SHA256'],RVA=s['RVA'],old=s['original']))
    k=json.loads((OUT/'pilots/audit.json').read_text())['pilots'][1];sites.append(dict(module=k['module'],SHA256=k['SHA256'],RVA=k['RVA'],old=k['original']))
    cache=Cache(OUT/'semantic-cache.sqlite');e.prove=cache.prove;results=[]
    try:
        for row in sites:
            assert sha(inventory[row['module']]['path'])==row['SHA256'];answer=e.search(bytes.fromhex(row['old']),seconds=2,max_candidates=64);results.append(dict(row,result=answer,source_entry_certificate=False,not_a_new_independent_space_producer=True))
        # Explicitly verify actual persistent hits, rather than only claiming
        # a cache exists. No performance/entry certificate comes from a hit.
        before=cache.hits
        for row in results:
            for alt in row['result']['alternatives']:assert e.prove(bytes.fromhex(row['old']),bytes.fromhex(alt['new']))['proved']
        receipt=dict(source_SHA256=sha(__file__),generator_SHA256=sha(R/'search_priority_perf_v62.py'),hits=cache.hits,misses=cache.misses,explicit_replay_hits=cache.hits-before,results=results,scope='Same seven windows, re-derived by a new search order. No double counting, no global integration approval.')
        (folder/'result.json').write_text(json.dumps(receipt,indent=2));print('PRIORITY',[(r['module'],hex(r['RVA']),len(r['result']['alternatives'])) for r in results],'cache replay hits',receipt['explicit_replay_hits'])
    finally:e.prove=cache.original;cache.close()
if __name__=='__main__':main()
