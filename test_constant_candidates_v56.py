"""Independent emitted-byte endpoints, including all raw arithmetic EFLAGS."""
import json,random
import constant_fold_v56 as f
from test_lea_mov_v52 import execute as oracle

def main():
    report=json.loads((f.O/'target-proofs.json').read_text());rng=random.Random(5600129);checks=0
    for window in report['windows']:
        old=bytes.fromhex(window['old'])
        for alternative in window['alternatives']:
            new=bytes.fromhex(alternative['new'])
            for n in range(256):
                values=[rng.getrandbits(32) for r in f.s.R];values[f.s.R.index('esp')]=0x90000
                flags=[0x202,0xcd7,0x8d7,2][n%4]
                before=oracle(old,32,values,flags);after=oracle(new,32,values,flags)
                assert before[:2]==after[:2],(window['name'],n,before,after);checks+=1
    automatic=json.loads((f.O/'automatic-constant-synthesis.json').read_text())
    for alternative in automatic['result']['alternatives']:
        for n in range(64):
            values=[rng.getrandbits(32) for r in f.s.R];values[f.s.R.index('esp')]=0x90000
            assert oracle(bytes.fromhex(automatic['original']),32,values,0xcd7)[:2]==oracle(bytes.fromhex(alternative['new']),32,values,0xcd7)[:2];checks+=1
    old=bytes.fromhex(report['kernel_fold'][0]['original'])[5:];new=bytes.fromhex(report['kernel_fold'][0]['alternative'])[5:];entries=[]
    for ecx in [0,0x81,0x10081,0x80081,0xffffffff]:
        values=[0x98765432 for r in f.s.R];values[f.s.R.index('esp')]=0x90000;values[f.s.R.index('ecx')]=ecx
        a,b=oracle(old,32,values,0x202),oracle(new,32,values,0x202)
        assert (a[:2]==b[:2])==(ecx==0x81)
        entries.append(dict(ECX=hex(ecx),equal=a[:2]==b[:2],original_registers=list(map(hex,a[0])),alternative_registers=list(map(hex,b[0])),original_flags=hex(a[1]),alternative_flags=hex(b[1])))
    f.s.v.dump(f.O/'candidate-tests.json',dict(status='PASS',emitted_program_comparisons=checks,all_GPRs_and_raw_EFLAGS=True,
        unrestricted_upper_bits_wraparound_signed_inputs=True,interior_entry_regressions=entries,
        endpoint_EIP_retargeting_is_separate_integration_gate=True,no_hardware_erratum_simulation_in_this_normal_ISA_oracle=True,production_promoted=False))
    print('V56 EMITTED CANDIDATES PASS',checks,'and5 interior entries',flush=True)

if __name__=='__main__':main()
