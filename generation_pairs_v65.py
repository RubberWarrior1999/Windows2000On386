"""Balanced same-corpus generation-only comparison; no repeated certificate IO."""
import time,hashlib,json
from dxt_v65 import *
import lane_ssa_v64 as S
import lane_permutation_search as original
import lane_search_v65 as optimized
import flag_grammar as G
def main():
    inputs=[];cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    for osname,folder in [('Windows2000',V64.parent/'lane-research-v63/corpus-groups'),('Server2003',V64/'server2003/groups')]:
        for p in sorted(folder.glob('*.json')):
            d=read(p);old=d.get('old',d.get('original_hex'));ops=[]
            for i in md.disasm(bytes.fromhex(old),0):
                a,b=[i.reg_name(o.reg) for o in i.operands];ops.append(dict(operation=i.mnemonic,destination=a,source=b,width=i.operands[0].size*8,mode=32,hex=i.bytes.hex(),form='source'))
            owners={G.ALIASES[r][0] for op in ops for r in (op['destination'],op['source'])};regs=[r for r,(full,_,_) in G.ALIASES.items() if full in owners];inputs.append((ops,regs,[c['instructions'] for c in d['candidates']]))
    samples=[];expected=None
    for index,label in enumerate(('baseline','optimized','optimized','baseline')):
        S.search=original.search if label=='baseline' else optimized.search;started=time.perf_counter();fingerprints=[];transitions=0
        for ops,regs,seeds in inputs:
            r=S.synthesize(ops,regs,32,seeds=seeds,max_states=16000,beam=256);transitions+=r['metrics']['transitions'];fingerprints.append(([c['hex'] for c in r['candidates']],r['metrics'],r['budgets']))
        elapsed=time.perf_counter()-started;digest=hashlib.sha256(json.dumps(fingerprints,sort_keys=True).encode()).hexdigest()
        if expected is None:expected=digest
        assert digest==expected
        samples.append(dict(index=index,implementation=label,seconds=elapsed,transitions=transitions,groups=len(inputs),result_sha256=digest));save('generation-pairs.json',dict(samples=samples,order='ABBA',all_results_identical=True,includes='Byte SSA + candidate generation only; same inputs loaded once, same budgets; no SMT/cache publication',complete=len(samples)==4));print(label,elapsed,flush=True)
if __name__=='__main__':main()
