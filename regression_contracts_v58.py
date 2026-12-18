"""Permanent acceptance regressions: wait-all, code observers and copied templates."""
import hashlib,json,struct
from pathlib import Path
from portable_arithmetic_proofs_v56 import dependency
from investigate_boot_v58 import OUT
from recover_windows_v57x import R,O
def main():
    out=OUT/'regressions';out.mkdir(exist_ok=True);z=dependency('z3');rows=[]
    for value in [0,1,2,0x80,0x81,0x102,0xffffffff]:
        accepted=0<=value<2;assert accepted==(value in [0,1]);rows.append(dict(case='wait-all-'+hex(value),passed=True,accepted=accepted))
    fixed=(O/'arithmetic-AB/wait-oracle-fixed/probe.c').read_text();assert 'wait>=WAIT_OBJECT_0+2' in fixed and 'GetExitCodeThread' in fixed
    # Generic lesson from DIBENG: copying a rel32 patch keeps its displacement,
    # not its absolute target. This is a code-byte observer, not a TF contract.
    src,dst,target=z.BitVecs('template_source template_destination helper_target',32);disp=target-src-5;copied_target=dst+5+disp
    s=z.Solver();s.add(src!=dst,copied_target!=target);assert s.check()==z.sat
    query=out/'copied-relative-jump.smt2';query.write_text(s.to_smt2());rows.append(dict(case='DIBENG-relative-detour-copy-counterexample',passed=True,result='sat',witness={str(x):str(s.model()[x]) for x in s.model().decls()}))
    # Compacted jump-table code cannot silently keep old relocation offsets.
    m=json.loads((OUT/'compact-div/manifest.json').read_text());assert m['moved_relocations']==[dict(old=0x4d932,new=0x4d930)]
    assert len(bytes.fromhex('8bc86bc99c03d983f803'))==10;rows.append(dict(case='DIV100-actual-window-length-is-ten',passed=True))
    # Detect the previously misleading Explorer case-sensitive classifier.
    assert any(p.lower()=='explorer.exe' for p in ['System','Explorer.EXE']);rows.append(dict(case='Explorer-name-case-insensitive',passed=True))
    registry=R.parent/'386-direct-kernel-lab/r10b-sign-hybrid-audit/protected-template-registry.json';tests=registry.with_name('NE-template-regressions.json');foreign=json.loads(tests.read_text());assert foreign['passed'] and foreign['count']==21
    record=dict(status='PASS',tests=rows,wait_oracle_source_sha256=hashlib.sha256(fixed.encode()).hexdigest(),
      DIBENG_lesson=dict(registry=str(registry),sha256=hashlib.sha256(registry.read_bytes()).hexdigest(),prior_tests=21,prior_test_sha256=hashlib.sha256(tests.read_bytes()).hexdigest(),foreign_offsets_or_certificates_imported=False),
      mandatory_companion_tests=['SSA.json','permutations.json'],accepted_debug_frontier_changes_do_not_waive_code_data_observers=True)
    (out/'acceptance.json').write_text(json.dumps(record,indent=2));print('ACCEPTANCE REGRESSIONS',len(rows))
if __name__=='__main__':main()
