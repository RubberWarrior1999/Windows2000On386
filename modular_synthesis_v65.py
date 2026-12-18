from dxt_v65 import *
from modular_arithmetic_v65 import execute,proposals
from contract_library_v64 import ProofCache
import flag_grammar as G
from dxt_timing_v64 import asm
from components_v61 import run_window
def main():
    z=dependency('z3');cs=dependency('capstone');cache=ProofCache(O/'math/modular-cache',z);rows=[]
    for mode in (16,32):
        for k,c,mask in [(365,76,255),(100,-14,255),(-146097,9,240),(0x1234b4,76,255),(0x76549e,-14,255),(365,76,65535),(100,-14,65535),(-146097,9,0xfff0)]:
            candidates=proposals(k,c,mask);old=asm(candidates[0]['assembly'],mode).hex();expected=execute(old,mode,z,cs)
            for proposal in candidates:
                raw=asm(proposal['assembly'],mode).hex();actual=execute(raw,mode,z,cs);proof=cache.equivalence(z.BoolVal(True),G.different(expected,actual,z),dict(mode=mode,k=k,c=c,mask=mask,old=old,new=raw,semantic_model_sha256=sha(R.parent/'superopt-shared-ssa-v61/modular_arithmetic_v65.py'),observables='all full GPR and final CMP flags'),paths=[z.BoolVal(True)]);assert proof['normal_state_proved']
                cases=[]
                if mode==32:
                    for seed in range(16):
                        a=run_window(bytes.fromhex(old),seed,'resident');b=run_window(bytes.fromhex(raw),seed,'resident');assert a==b and a['reached_end'] and not a['error'];cases.append(dict(seed=seed,passed=True))
                rows.append(dict(mode=mode,k=k,c=c,mask=mask,old=old,new=raw,old_bytes=len(old)//2,new_bytes=len(raw)//2,proposal=proposal,proof=proof,concrete_cases=cases,source='Synthetic demand-directed grammar exercise; not a real Windows RVA',integration_certificate=None))
    save('math/modular-synthesis.json',dict(rows=rows,proofs=len(rows),concrete_comparisons=sum(len(r['concrete_cases']) for r in rows),cache_metrics=cache.metrics,full_GPR=True,final_flags='Defined by final CMP; intermediate IMUL flags modeled including undefined bits',certified_bytes=0))
    print('Modular proposals',len(rows),'proved')
if __name__=='__main__':main()
