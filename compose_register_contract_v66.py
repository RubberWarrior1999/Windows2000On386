"""New scoped concurrency obligation; reuse existing UNSAT/SAT lemmas."""
import sys
from v66_common import *
sys.path.insert(0,str(R.parent/'superopt-shared-ssa-v61'))
from register_window_contract_v66 import classify,lift

def main():
    import arithmetic100_v66 as A
    cs=dependency('capstone');formal=read(O/'arithmetic/100-exact24.json');assert sha(A.SOURCE)==formal['source_sha256'];proofs={r['name']:r for r in formal['proofs']}
    names=['compositional-all-GPR-final-flags','non-vacuous-domain','DIV-no-zero-and-no-overflow']
    encodings=[]
    for name in names:
        raw=Path(proofs[name]['query']).read_bytes();canonical=raw.decode('utf-8').replace('\r\n','\n').encode('utf-8');assert hashlib.sha256(canonical).hexdigest()==proofs[name]['sha256'];encodings.append(dict(name=name,canonical_UTF8_LF_SHA256=proofs[name]['sha256'],raw_file_SHA256=hashlib.sha256(raw).hexdigest(),CRLF_count=raw.count(b'\r\n'),original_file_unchanged=True))
    old=classify(cs,A.OLD,32);new=classify(cs,A.NEW,32);rule=lift(*(proofs[n] for n in names),old,new)
    regressions=[]
    for label,raw in [('MOV-memory','8b01'),('XCHG-memory','870424'),('PUSH-implicit-stack','50'),('MOV-CR0','0f20c0'),('LOCK-register','f001c0')]:
        bad=classify(cs,bytes.fromhex(raw),32);assert not bad['register_only'];regressions.append(label)
    assert classify(cs,bytes.fromhex('8d4100'),32)['register_only']
    assert classify(cs,bytes.fromhex('66678d00'),32)['register_only']
    try:lift(dict(proofs[names[0]],status='unknown'),proofs[names[1]],proofs[names[2]],old,new);raise AssertionError('UNKNOWN accepted')
    except ValueError:regressions.append('UNKNOWN-is-not-proof')
    save('arithmetic/100-concurrency-composition.json',dict(identity=dict(source_OS='Server2003',image_SHA256=A.SOURCE_SHA,RVA=A.RVA,mode=32),old_classification=old,new_classification=new,rule=rule,entry_evidence='arithmetic/100-public-API.json',owned_mapping_evidence='Windows/native-batch/v66-native-batch-r1/analysis.json',query_encodings=encodings,native_baseline_threading='R1 false-negative wait harness: WAIT_ALL returned3 (valid for4 objects). R2 individually joined all threads,512completed each,4096calls,zero failures.',context_closed_for_whole_OS=False,new_SMT_queries=0,local_proofs_not_repeated=True,regressions=regressions,generic_module=str(R.parent/'superopt-shared-ssa-v61/register_window_contract_v66.py'),generic_module_SHA256=sha(R.parent/'superopt-shared-ssa-v61/register_window_contract_v66.py')))
    print('Register-window conditional concurrency composition retained; six negative regressions; no OS certificate',flush=True)

if __name__=='__main__':main()
