"""Independent execution of every generated candidate and byte encodings."""
import json,random
import superopt_ssa_v55 as s
from test_lea_mov_v52 import execute as oracle
O=s.O;z=s.z
def main():
    catalog=json.loads((O/'merged-catalog.json').read_text());rng=random.Random(5517);comparisons=0;cases=0
    for row in catalog['windows']:
        old=bytes.fromhex(row['original'])
        for n in range(32):
            values=[rng.getrandbits(32) for r in s.R] if n>=5 else [[0,0xffffffff,1,0x80000000,0x7fffffff][n]]*8
            flags=2|(rng.getrandbits(12)&0xcd5);reference=oracle(old,32,values,flags)
            for a in row['alternatives']:
                actual=oracle(bytes.fromhex(a['new']),32,values,flags)
                assert reference[:2]==actual[:2],(row['name'],a['new'],reference,actual)
                comparisons+=1
        cases+=1
    # Concrete beam filtering is independently checked, not trusted as a proof.
    initial=s.execute(b'');pool=s.terminal_programs(initial,['eax','edx'],32,['eax','edx','ebx'],[0,1,7,-1]);terminal_checks=0
    for code in pool:
        i=s.m.instructions(code)[0]
        for n in range(4):
            values={r:rng.getrandbits(32) for r in s.R};concrete=s.concrete_transfer(i,values)
            actual=oracle(code,32,[values[r] for r in s.R],0x202)
            assert actual[0]==[concrete[r] for r in s.R],(code.hex(),concrete,actual)
            terminal_checks+=1
    s.v.dump(O/'candidate-tests.json',dict(status='PASS',windows=cases,generated_candidate_comparisons=comparisons,
        concrete_search_terminal_checks=terminal_checks,all_full_GPRs_and_full_EFLAGS_equal=True,
        internal_EIP_identity_not_required=True,source_of_truth='Independent Unicorn execution of the emitted bytes; SMT queries are separate.',
        proof_lifetime='Only the exact catalog/source hashes tested; no Windows integration or OS performance inferred.'))
    print('GENERATED CANDIDATES PASS',comparisons,'terminal checks',terminal_checks,flush=True)
if __name__=='__main__':main()
