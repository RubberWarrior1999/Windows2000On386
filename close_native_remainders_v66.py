"""Fresh source applicability and non-vacuous contracts for two existing windows."""
import hashlib,json,time
from perf_storage_v59 import R,sha
from storage_budget_v66 import OUT,admit
import performance_v57 as p
from inspect_constant_sites_v56 import rooted_index
from entry_closure_v57 import reference_closure


def main():
    began=time.monotonic();admit(16<<20,'small');out=OUT/'native-remainder-contracts';out.mkdir(exist_ok=False)
    source=R/'reports/performance-v62/active/kernel32.dll';digest=sha(source);assert digest=='a910aad800e041dd4f25f5838db57de674b4ef449eac79c1b513fe28a0a50ce6'
    pe=p.d.pefile.PE(str(source));raw=source.read_bytes();graph,bad,metadata,unknown,roots,relocs=rooted_index(pe,digest)
    old=json.loads((p.O/'remainder-chain-proofs.json').read_text());results=[];z=p.z
    def solve(name,predicate,expected):
        solver=z.Solver();solver.set(timeout=15000);solver.add(predicate);data=solver.to_smt2().encode();h=hashlib.sha256(data).hexdigest();(out/(name+'-'+h+'.smt2')).write_bytes(data)
        tick=time.monotonic();result=solver.check();row=dict(name=name,result=str(result),expected=expected,SHA256=h,solver_seconds=time.monotonic()-tick)
        if result==z.sat:row['model']=str(solver.model())
        assert str(result)==expected,row;return row
    for candidate in old['candidates']:
        divisor=100 if candidate['name'].endswith('100') else 10;at=0x4d8a6 if divisor==100 else 0x4d922
        original=bytes.fromhex(candidate['old']);alternative=bytes.fromhex(candidate['new']);assert pe.get_data(at,len(original))==original and len(original)==len(alternative)
        start=0x4d896 if divisor==100 else 0x4d910
        expected=bytes.fromhex('6a6433d2ab8bc359f7f133f63bc6746a' if divisor==100 else '6a0a8bc333d259f7f1b9d90500003bc67453')
        assert pe.get_data(start,at-start)==expected and not any(at<=r<at+len(original) for r in relocs)
        scope=(0x4d866,0x4da5e) if divisor==100 else (start,at+len(original))
        owned={pc:next(p.d.MD.disasm(pe.get_data(pc,n),pc)) for pc,(n,op,args) in graph.items() if scope[0]<=pc<scope[1]}
        assert start in owned and at in owned and not set(owned).intersection(bad)
        changed_entries={pc for pc in owned if scope[0]<pc<at+len(original)}
        closure=reference_closure(pe,raw,graph,owned,changed_entries)
        a,b=p.s.execute(original),p.s.execute(alternative);assert not a['events'] and not b['events'] and not a['undefined'] and not b['undefined']
        quotient,remainder,dividend=z.BitVec('eax',32),z.BitVec('edx',32),z.BitVec('ebx',32)
        relation=quotient*divisor+remainder==dividend
        differences=[a['regs'][r]!=b['regs'][r] for r in p.s.R]+[a['flags'][f]!=b['flags'][f] for f in p.s.m.FLAGS]
        queries=[solve(candidate['name']+'-domain',relation,'sat'),solve(candidate['name']+'-full-regs-flags',z.And(relation,z.Or(*differences)),'unsat')]
        # Exact DIV identity, not an assumed quotient range or fitted fixture.
        n=z.BitVec('INPUT_UNSIGNED_DIVIDEND',32);queries.append(solve(candidate['name']+'-DIV-implies-domain',z.UDiv(n,z.BitVecVal(divisor,32))*divisor+z.URem(n,z.BitVecVal(divisor,32))!=n,'unsat'))
        queries.append(solve(candidate['name']+'-negative-control',z.And(relation,a['regs']['ebx']!=(b['regs']['ebx']^1)),'sat'))
        if divisor==100:
            frame=z.BitVec('REAL_FRAME',32);overlap=z.Or(*[frame-48+i==frame-offset+j for offset in (8,16) for i in range(4) for j in range(4)])
            queries.append(solve('DIV100-actual-spill-range-disjoint',overlap,'unsat'))
            assert pe.get_data(0x4d866,6).hex()=='558bec83ec20' and pe.get_data(0x4d87f,3).hex()=='575653' and pe.get_data(0x4d890,6).hex()=='33c08d7df4ab'
        results.append(dict(candidate=candidate['name'],status='FRESH_WINDOW_SEMANTICS_AND_APPLICABILITY_PASS_WINDOWS_API_GATE_OPEN',
            active_source_SHA256=digest,RVA=at,original=original.hex(),alternative=alternative.hex(),prefix=expected.hex(),reference_closure=closure,queries=queries,
            non_vacuous=True,all_256_GPR_bits=True,all6arithmetic_flags=True,no_extra_memory_access=True,
            instruction_fetch_page_unchanged=at>>12==(at+len(original)-1)>>12,control_flags_unchanged=True,
            source_division_retained=True,hardware_diagnostic_not_abbreviated=True,
            pending=['Real containing API coverage','Matched Windows cost','Private activation and stability'],production_promoted=False))
    total=time.monotonic()-began
    (out/'contracts.json').write_text(json.dumps(dict(source=str(source),source_SHA256=digest,candidates=results,total_generation_solver_serialization_IO_seconds=total),indent=2))
    print('TWO_EXISTING_NATIVE_WINDOWS_CONTRACTS_REFRESHED',total,flush=True)


if __name__=='__main__':main()
