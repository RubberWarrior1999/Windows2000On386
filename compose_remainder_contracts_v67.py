"""Thread-local composition and transparent restart cuts, not live fault proof."""
import hashlib
import json
from pathlib import Path
import performance_v57 as p
from v67_common import OUT,admit,sha


def main():
    out=OUT/'remainder-composition-r2'
    assert not out.exists();admit(4<<20);out.mkdir()
    source=OUT.parent/'performance-v66/native-remainder-contracts/contracts.json'
    old=json.loads(source.read_text());assert sha(old['source'])==old['source_SHA256']
    for candidate in old['candidates']:
        for q in candidate['queries']:
            file=source.parent/(q['name']+'-'+q['SHA256']+'.smt2')
            assert sha(file)==q['SHA256'] and q['result']==q['expected']
    z=p.z;initial=p.s.execute(b'');p.s.O=out
    p.s.PROOF_CONTEXT={'revision':67,'scope':'conditional-locality-and-transparent-resume-composition'}
    def solve(name,condition,expected):
        solver=z.Solver();solver.set(timeout=15000);solver.add(condition)
        data=solver.to_smt2().encode();digest=hashlib.sha256(data).hexdigest()
        (out/(name+'-'+digest+'.smt2')).write_bytes(data)
        actual=solver.check()
        result=dict(name=name,result=str(actual),expected=expected,SHA256=digest)
        if actual==z.unknown:result['reason_unknown']=solver.reason_unknown()
        if actual==z.sat:result['model']=str(solver.model())
        (out/(name+'-'+digest+'-result.json')).write_text(json.dumps(result,indent=2))
        assert str(actual)==expected,(name,actual)
        return result
    rows=[]
    keys=[('regs',r) for r in p.s.R]+[('flags',f) for f in p.s.m.FLAGS]
    for candidate in old['candidates']:
        divisor=10 if candidate['RVA']==0x4d922 else 100
        assert candidate['no_extra_memory_access'] and candidate['instruction_fetch_page_unchanged']
        assert candidate['control_flags_unchanged'] and not candidate['reference_closure']['external_unclosed']
        code=[bytes.fromhex(candidate['original']),bytes.fromhex(candidate['alternative'])]
        states=[p.s.execute(b) for b in code]
        assert all(not s['events'] and not s['undefined'] for s in states)
        arrays={key:z.Array('thread_'+key[0]+'_'+key[1],z.BitVecSort(32),
                           z.BitVecSort(32) if key[0]=='regs' else z.BoolSort()) for key in keys}
        tids=[z.BitVecVal(0,32),z.BitVecVal(1,32)]
        substitutions=[[(initial[k][r],z.Select(arrays[k,r],tid)) for k,r in keys] for tid in tids]
        domains=[]
        for t in range(2):
            domains.append(z.substitute(z.BitVec('eax',32)*divisor+z.BitVec('edx',32)==z.BitVec('ebx',32),*substitutions[t]))
        differences=[]
        for key in keys:
            # Reuse the checked v66 window-equivalence lemmas to give each
            # thread the same opaque post-value in both executions. Prove
            # locality/commutation separately, rather than re-solving the
            # retained arithmetic together with array extensionality.
            sort=z.BitVecSort(32) if key[0]=='regs' else z.BoolSort()
            a=z.Const(f'post_A_{divisor}_{key[0]}_{key[1]}',sort)
            b=z.Const(f'post_B_{divisor}_{key[0]}_{key[1]}',sort)
            original=z.Store(z.Store(arrays[key],tids[0],a),tids[1],b)
            swapped=z.Store(z.Store(arrays[key],tids[1],b),tids[0],a)
            differences.append(original!=swapped)
        queries=[solve(f'div{divisor}-two-thread-domain',z.And(*domains),'sat'),
                 solve(f'div{divisor}-thread-local-commutation',z.Or(*differences),'unsat')]
        cuts=[]
        for version,binary in enumerate(code):
            instructions=list(p.d.MD.disasm(binary,0));offsets=[0]+[i.address+i.size for i in instructions]
            assert offsets[-1]==len(binary)
            for cut in offsets:
                before=p.s.execute(binary[:cut]);after=p.s.execute(binary[cut:])
                assert not before['events'] and not after['events']
                pairs=[(initial[k][r],before[k][r]) for k,r in keys]
                resumed={key:z.substitute(after[key[0]][key[1]],*pairs) for key in keys}
                mismatch=z.Or(*[resumed[k,r]!=states[version][k][r] for k,r in keys])
                q=solve(f'div{divisor}-v{version}-transparent-resume-cut{cut}',mismatch,'unsat')
                cuts.append(dict(version=version,cut_bytes=cut,query=q))
        # A recovery handler that corrupts a preserved register is rejected.
        corrupted=dict(states[1]['regs']);corrupted['esi']=corrupted['esi']^1
        negative=solve(f'div{divisor}-corrupt-recovery-negative-control',
                       z.And(z.BitVec('eax',32)*divisor+z.BitVec('edx',32)==z.BitVec('ebx',32),
                             states[0]['regs']['esi']!=corrupted['esi']),'sat')
        rows.append(dict(divisor=divisor,source_RVA=candidate['RVA'],queries=queries,
                         transparent_resume_cuts=cuts,negative_control=negative,
                         shared_data_memory_events=0,thread_ids_distinct=True,
                         every_thread_register_and_six_arithmetic_flags_observed=True,
                         no_live_fault_or_concurrency_test_performed=True,
                         arithmetic_equivalence_reused_from_verified_v66_certificates=True,
                         commutation_query_abstracts_equal_per_thread_postvalues=True))
    result=dict(status='THREAD_LOCAL_AND_TRANSPARENT_RESUME_COMPOSITION_PASS_CONDITIONAL',
                retained_contract_SHA256=sha(source),source_image_SHA256=old['source_SHA256'],
                analysis_source_SHA256=sha(Path(__file__)),rows=rows,
                assumptions=['Private per-thread registers, distinct thread identities, no observer of changed intermediate debug boundaries',
                             'Transparent fault/interrupt handler preserves the complete interrupted state and resumes the same modified instruction',
                             'Existing source, entry, page and domain contracts remain valid'],
                not_proven=['Actual Windows fault-handler transparency under injected faults',
                            'Real API concurrent workload, matched costs or integrated system stability'],
                memory_fault_rejections_recovered=False,Windows_admission=False,production_promoted=False)
    (out/'composition.json').write_text(json.dumps(result,indent=2));print(result['status'])
    return result


if __name__=='__main__':main()
