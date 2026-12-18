"""Conditional private-stack memory composition for the exact installed mapper.

The discharged SMT obligations are deliberately separate from Windows ownership,
guard-page recovery and indirect-entry qualification.
"""
import hashlib
import json
from pathlib import Path

import validate_compact_v56 as v
from v67_common import OUT, admit, sha


def main():
    out = OUT/'installed-msvcrt-memory-composition'
    assert not out.exists()
    admit(2 << 20)
    out.mkdir()
    (out/'analysis-source.py').write_bytes(Path(__file__).read_bytes())
    proof_path = OUT/'installed-msvcrt-adaptation-contract/contract.json'
    entry_path = OUT/'installed-msvcrt-entry-audit/audit.json'
    proof, entry = json.loads(proof_path.read_text()), json.loads(entry_path.read_text())
    candidate_path = OUT/'installed-msvcrt-fullstate-adaptation/candidate.json'
    assert proof['adaptation']['candidate_SHA256'] == entry['candidate_SHA256'] == sha(candidate_path)
    assert proof['adaptation']['all_256_GPR_bits_equal']
    assert proof['adaptation']['five_defined_arithmetic_flags_equal']
    assert all(q['result'] == q['expected'] for q in proof['queries'])
    candidate = bytes.fromhex(json.loads(candidate_path.read_text())['code'])
    md = v.f.d.MD
    insns = list(md.disasm(candidate, 0x1f14))
    assert sum(i.size for i in insns) == len(candidate) == 115
    accesses = []
    for i in insns:
        mem = [o for o in i.operands if o.type == v.f.d.X86_OP_MEM]
        if mem:
            assert i.address == 0x1f14 and i.bytes.hex() == '8b542404'
            accesses.append(dict(RVA=i.address,kind='read',entry_SP_offset=4,bytes=4))
        if i.mnemonic == 'ret':
            assert i.op_str == ''
            accesses.append(dict(RVA=i.address,kind='return-address-read',entry_SP_offset=0,bytes=4))
        assert i.mnemonic not in ['push','pop','call','xchg','cmpxchg','xadd']
        assert i.bytes[0] != 0xf0
    events = proof['actual_original_stack_events']
    assert {(e['entry_SP_offset'],e['bytes']) for e in events if e['kind']=='argument-read'} == {(4,4)}
    assert {(e['entry_SP_offset'],e['bytes']) for e in events if e['kind']=='return-address-read'} == {(0,4)}
    scratch = [e for e in events if e['kind'].startswith('private-stack-')]
    assert scratch and all(-16 <= e['entry_SP_offset'] <= -4 and e['bytes']==4 for e in scratch)
    z = v.z
    bv = lambda n:z.BitVecVal(n & 0xffffffff,32)
    sp, observer = z.BitVecs('entry_SP observer_address',32)
    # No address wrap; all retained argument/return reads are in the same domain.
    domain = z.And(z.UGE(sp,bv(16)),z.ULE(sp,bv(0xfffffff8)),sp & bv(3)==0)
    private = lambda a:z.And(z.UGE(a,sp-bv(16)),z.ULT(a,sp))
    mem = z.Array('initial_memory',z.BitVecSort(32),z.BitVecSort(8))
    oldmem = mem
    # Arbitrary final bytes overapproximate every original conditional spill path.
    for n in range(16):
        oldmem = z.Store(oldmem,sp-bv(16)+bv(n),z.BitVec('scratch_final_byte_'+str(n),8))
    queries=[]
    def solve(name,condition,expected):
        solver=z.Solver();solver.set(timeout=15000);solver.add(condition)
        data=solver.to_smt2().encode();h=hashlib.sha256(data).hexdigest()
        (out/(name+'-'+h+'.smt2')).write_bytes(data)
        answer=solver.check();record=dict(name=name,result=str(answer),expected=expected,SHA256=h)
        if answer==z.sat:record['model']=str(solver.model())
        if answer==z.unknown:record['reason_unknown']=solver.reason_unknown()
        queries.append(record);(out/'queries-progress.json').write_text(json.dumps(queries,indent=2))
        assert str(answer)==expected
    solve('aligned-valid-frame-domain',domain,'sat')
    solve('private-spills-invisible-outside-owned-frame',z.And(domain,z.Not(private(observer)),z.Select(oldmem,observer)!=z.Select(mem,observer)),'unsat')
    solve('argument-and-return-eight-bytes-not-private',z.And(domain,z.Or(*[private(sp+bv(n)) for n in range(8)])),'unsat')
    retained=[]
    for offset in (0,4):
        differences=[z.Select(oldmem,sp+bv(offset+n))!=z.Select(mem,sp+bv(offset+n)) for n in range(4)]
        solve('retained-DWORD-read-offset-'+str(offset),z.And(domain,z.Or(*differences)),'unsat')
        retained.append(dict(entry_SP_offset=offset,bytes=4))
    # Negative control: privacy is substantive, since original leaves spill bytes.
    solve('negative-observer-inside-private-frame',z.And(domain,private(observer),z.Select(oldmem,observer)!=z.Select(mem,observer)),'sat')
    a,b=z.BitVecs('thread_A_private_byte thread_B_private_byte',32)
    va,vb=z.BitVecs('thread_A_value thread_B_value',8)
    ab=z.Store(z.Store(mem,a,va),b,vb);ba=z.Store(z.Store(mem,b,vb),a,va)
    solve('disjoint-thread-private-byte-writes-commute',z.And(a!=b,ab!=ba),'unsat')
    result=dict(status='CONDITIONAL_PRIVATE_STACK_PROJECTION_AND_RETAINED_READS_PROVED_WINDOWS_OWNERSHIP_OPEN',
                source_SHA256=proof['installed_image_SHA256'],candidate_SHA256=sha(candidate_path),
                full_register_flag_proof_SHA256=sha(proof_path),entry_audit_SHA256=sha(entry_path),
                analysis_source_SHA256=sha(Path(__file__)),queries=queries,
                original_memory_events=events,candidate_memory_events=accesses,
                retained_data_read_widths=retained,new_data_addresses_or_writes=False,
                private_frame_bytes_removed_from_observable_projection=16,
                original_frame_bytes_not_equal_in_general=True,
                mandatory_preconditions=[
                    'EntrySP aligned4, >=16 and <=FFFFFFF8; flat valid user stack.',
                    'Original scratch [EntrySP-16,EntrySP) is private, valid writable memory, not MMIO/shared/guard/noaccess.',
                    'Return DWORD at EntrySP and argument DWORD at EntrySP+4 readable with unchanged values.',
                    'No other thread, callback, stack inspector or data breakpoint observes the scratch bytes as application state.',
                    'Code is immutable during calls; only the legitimate entry is used.',
                    'Exceptions/interrupts preserve a restartable state for the actual modified instruction.'
                ],
                actual_Windows_stack_ownership_certified=False,
                actual_guard_page_or_AV_recovery_certified=False,
                actual_concurrency_or_debugging_certified=False,
                indirect_entry_closure=False,system_integration_admitted=False,binary_modified=False)
    (out/'composition.json').write_text(json.dumps(result,indent=2))
    print(result['status'],len(queries))
    return result


if __name__=='__main__':
    main()
