"""Actual caller proves the helper's undefined AF dead before any consumer."""
import json
import superopt_ssa_v55 as s
import capstone.x86_const as xc
O=s.O;z=s.z
def main():
    row=json.loads((s.v.R/'reports/maxperf-v54/component.json').read_text());p=s.d.pefile.PE(row['source'])
    code=p.get_data(0x4199,7);ins=s.m.instructions(code)
    assert [(i.mnemonic,i.op_str) for i in ins]==[('mov','ecx, dword ptr [esp + 0x14]'),('add','esp, 4')]
    read_af=getattr(xc,'X86_EFLAGS_TEST_AF');modify_af=getattr(xc,'X86_EFLAGS_MODIFY_AF')
    assert not any(i.eflags&read_af or i.mnemonic in ['pushf','pushfd','lahf'] for i in ins)
    assert ins[-1].eflags&modify_af
    state=s.m.execute(code);differences=[]
    for expr in list(state['regs'].values())+list(state['flags'].values()):
        a=z.substitute(expr,(z.Bool('AF'),z.BoolVal(False)));b=z.substitute(expr,(z.Bool('AF'),z.BoolVal(True)));differences.append(a!=b)
    solver=z.Solver();solver.add(z.Or(*differences));assert solver.check()==z.unsat
    path=O/'proofs/caller-AF-dead.smt2';path.write_text(solver.to_smt2())
    assert len(state['events'])==1 and state['events'][0]['kind']=='read' and state['events'][0]['width']==4
    s.v.dump(O/'component-flag-liveness.json',dict(status='PASS',source_sha256=row['source_sha256'],
        helper_call_rva=0x4194,caller_window_rva=0x4199,unchanged_bytes=code.hex(),
        instructions=[i.mnemonic+' '+i.op_str for i in ins],no_AF_consumer_before_defined_write=True,
        all_caller_GPRs_and_flags_after_ADD_independent_of_incoming_AF=True,query=str(path),sha256=s.d.sha(path.read_bytes()),
        memory='The one unchanged32-bit caller stack read retains its address, width and PC; transparent recovery resumes the same MOV then the AF-killing ADD. No extra access is added.',
        scope='Exact private helper/control87 caller, not arbitrary entry to internal PCs. Raw full EFLAGS also matched in exhaustive component execution and fourCPU fault ROMs.',
        production_promoted=False))
    print('REAL CALLER AF LIVENESS PASS',flush=True)
if __name__=='__main__':main()
