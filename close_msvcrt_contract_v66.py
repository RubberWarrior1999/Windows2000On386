"""Fresh, source-bound helper proof; no historical output is overwritten."""
import hashlib,json,time
from pathlib import Path
import validate_compact_v56 as v
from perf_storage_v59 import R,sha
from storage_budget_v66 import OUT,admit


def main():
    admit(8<<20,'small');out=OUT/'msvcrt-contract-r2';out.mkdir(exist_ok=False)
    row=json.loads((R/'reports/constant-fold-v56/compact/byte-compares/component.json').read_text())
    original,alternative=Path(row['source']),Path(row['path'])
    assert sha(original)==row['source_sha256'] and sha(alternative)==row['sha256']
    p,q=[v.f.d.pefile.PE(str(x)) for x in (original,alternative)]
    a_nodes,b_nodes=v.decode_function(p),v.decode_function(q)
    assert len(a_nodes)==49 and len(b_nodes)==47
    for nodes in (a_nodes,b_nodes):
        for pc,i in nodes.items():
            if pc==0x40dc:assert bytes(i.bytes).hex()=='668b542404'
            elif i.mnemonic not in ('lea','ret'):
                assert not any(o.type==v.f.d.X86_OP_MEM for o in i.operands)
    started=time.monotonic();(ar,a),_=v.symbolic(p,'v66_reference');(br,b),_=v.symbolic(q,'v66_private')
    z=v.z;results=[]
    def solve(name,expression,expect):
        solver=z.Solver();solver.set(timeout=60000);solver.add(expression)
        raw=solver.to_smt2().encode();digest=hashlib.sha256(raw).hexdigest()
        (out/(name+'-'+digest+'.smt2')).write_bytes(raw)
        before=time.monotonic();answer=solver.check()
        item=dict(name=name,result=str(answer),expected=expect,SHA256=digest,seconds=time.monotonic()-before)
        if answer==z.sat:item['model']=str(solver.model())
        results.append(item);assert str(answer)==expect,item
    solve('domain-feasible',z.BoolVal(True),'sat')
    solve('uncovered-return-domain',z.Or(z.Not(ar),z.Not(br)),'unsat')
    diff=[a['regs'][r]!=b['regs'][r] for r in v.s.R]+[a['flags'][f]!=b['flags'][f] for f in v.s.m.FLAGS if f!='AF']
    solve('helper-GPR-defined-flags',z.Or(*diff),'unsat')
    caller=p.get_data(0x4199,7);assert caller.hex()=='8b4c241483c404' and q.get_data(0x4199,7)==caller
    ac,bc=v.apply(caller,a,0x4199,'v66_original_caller'),v.apply(caller,b,0x4199,'v66_private_caller')
    diff=[ac['regs'][r]!=bc['regs'][r] for r in v.s.R]+[ac['flags'][f]!=bc['flags'][f] for f in v.s.m.FLAGS]
    solve('caller-GPR-all-arithmetic-flags',z.Or(*diff),'unsat')
    solve('negative-control-EAX-bit',ac['regs']['eax']!=(bc['regs']['eax']^1),'sat')
    imports={d.dll.decode():[i.name.decode() if i.name else '#'+str(i.ordinal) for i in d.imports] for d in q.DIRECTORY_ENTRY_IMPORT}
    kernel=v.f.d.pefile.PE(str(R/'reports/performance-v62/active/kernel32.dll'))
    exports={e.name.decode() for e in kernel.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    unresolved=[(dll,n) for dll,names in imports.items() for n in names if dll.lower()!='kernel32.dll' or n not in exports]
    assert not unresolved,unresolved
    changed=[i for i,(x,y) in enumerate(zip(original.read_bytes(),alternative.read_bytes())) if x!=y]
    checksum=set(range(p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')+4))
    admitted=set(range(p.get_offset_from_rva(0x4117),p.get_offset_from_rva(0x416e)))|checksum
    # The unchanged cold-tail JMP instructions must target the relocated main
    # body labels. Their displacement bytes are part of the same owned CFG.
    for pc,i in a_nodes.items():
        if pc>=0x8400 and i.mnemonic=='jmp':
            start=p.get_offset_from_rva(pc)+i.imm_offset
            admitted.update(range(start,start+i.imm_size))
    assert set(changed)<=admitted and original.stat().st_size==alternative.stat().st_size
    report=dict(status='FRESH_SMT_AND_STATIC_PASS_WINDOWS_GATES_OPEN',source=str(original),source_SHA256=sha(original),
        alternative=str(alternative),alternative_SHA256=sha(alternative),source_script_SHA256=sha(Path(__file__)),
        dependency_script_SHA256=sha(R/'validate_compact_v56.py'),solver_version=z.get_version_string(),queries=results,
        unrestricted_input_word_bits=16,unrestricted_initial_GPR_bits=256,domain_satisfiable=True,
        helper_AF_undefined_not_equated=True,caller_all_six_arithmetic_flags_equal=True,
        control_flags='No PUSHF/POPF, privileged flag instruction or control flag write occurs in either CFG',
        data_access='Same initial WORD [ESP+4], RET DWORD [ESP]; no shared data, extra read or write',
        instructions=[len(a_nodes),len(b_nodes)],code_bytes_recovered=13,file_bytes_saved=0,
        imports=imports,unresolved_imports=unresolved,changed_file_bytes=len(changed),
        closed_scope='Exact WIN9XUPG DLL source and owned caller at RVA4199; does not certify a different installed MSVCRT',
        pending=['Actual Windows loader and API execution','Windows exception and debug recovery','Windows concurrency and matched timing','Persistence across clean Windows restart','Private integration stability'],
        production_promoted=False,seconds=time.monotonic()-started)
    (out/'contract.json').write_text(json.dumps(report,indent=2));print(report['status'],report['seconds'],flush=True)


if __name__=='__main__':main()
