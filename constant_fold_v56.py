"""Targeted all-register/flag proofs and bounded arithmetic alternatives.

Experiments remain separate from v55, source binaries and both retained media.
"""
import json
from pathlib import Path
import superopt_ssa_v55 as s
import superopt_chains_v55 as dp
R=s.d.R;O=R/'reports/constant-fold-v56'
s.O=O;s.PROOF_CONTEXT={'revision':56};s.BUDGET['SMT_timeout_ms']=1500
z=s.z;d=s.d

def prove(old,new,name,pre=None):
    return s.verify(old,new,precondition=pre,save=O/'proofs'/(name+'.smt2'))

def prove_by_definitions(old,new,name,definitions=()):
    """Exact input substitution, not an assumed range or dropped observable."""
    substitutions=[(z.BitVec(reg,32),value) for reg,value in definitions]
    condition=z.And(*[a==b for a,b in substitutions]) if substitutions else z.BoolVal(True)
    feasible=z.Solver();feasible.add(condition);assert feasible.check()==z.sat
    a,b=s.execute(old),s.execute(new);assert not a['events'] and not b['events'] and not a['undefined'] and not b['undefined']
    differences=[]
    for category,names in [('regs',s.R),('flags',s.m.FLAGS)]:
        for reg in names:
            left=z.simplify(z.substitute(a[category][reg],*substitutions),som=True) if substitutions else z.simplify(a[category][reg],som=True)
            right=z.simplify(z.substitute(b[category][reg],*substitutions),som=True) if substitutions else z.simplify(b[category][reg],som=True)
            differences.append(z.simplify(left!=right,som=True))
    solver=z.Solver();solver.set(timeout=5000);solver.add(z.Or(*differences));result=solver.check()
    s.record_counterexample(solver,result,'EXACT_DEFINITIONAL_SUBSTITUTION_ALL_REGS_FLAGS')
    data=solver.to_smt2().encode();path=O/'proofs'/(name+'-'+d.sha(data)+'.smt2');path.write_bytes(data)
    return dict(proved=result==z.unsat,result=str(result),precondition_satisfiable=True,precondition=condition.sexpr(),
        strategy='Exact substitution of definitional equalities; all remaining inputs arbitrary, no final observable omitted',
        all_256_GPR_bits=True,all_six_arithmetic_flags_defined_and_equal=True,query=str(path),sha256=d.sha(data))

def asm(raw):return [i.mnemonic+' '+i.op_str for i in s.m.instructions(raw)]

def main():
    O.mkdir(exist_ok=True);(O/'proofs').mkdir(exist_ok=True)
    prior=json.loads((R/'reports/superopt-v55/real-catalog.json').read_text())['sites'];windows=[];entries=[]
    old=bytes.fromhex('b981000000b800a01704f7e183fa02')
    new=d.asm('mov ecx,0x81;mov eax,0x0fe7a000;lea edx,[ecx-127];cmp edx,edx',0)
    assert len(old)==len(new)==15 and 0x417a000*0x81==0x20fe7a000
    mainproof=prove(old,new,'user-fifteen-byte-fold');assert mainproof['proved']
    interior=prove(old[5:],new[5:],'interior-arbitrary-ECX');assert interior['result']=='sat'
    constrained=prove(old[5:],new[5:],'interior-ECX-equals-81',z.BitVec('ecx',32)==0x81);assert constrained['proved']
    # The exact low-half congruence has only one solution since the odd part
    # of 0x417a000 is invertible modulo the remaining power of two; high EDX
    # and the selected LEA/flags narrow it further. Check necessity directly.
    a,b=s.execute(old[5:]),s.execute(new[5:]);same=z.And(*([a['regs'][r]==b['regs'][r] for r in s.R]+[a['flags'][f]==b['flags'][f] for f in s.m.FLAGS]))
    solver=z.Solver();solver.set(timeout=1500);solver.add(same,z.BitVec('ecx',32)!=0x81);necessary=str(solver.check());assert necessary=='unsat'
    payload=solver.to_smt2().encode();path=O/'proofs'/('ECX-precondition-necessary-'+d.sha(payload)+'.smt2');path.write_bytes(payload)
    for module,start in [('ntoskrnl.exe',0x153941),('ntkrnlmp.exe',0x158e75)]:
        source=next(r for r in prior if r['module']==module and r['rva']==start)
        assert d.sha(Path(source['source']).read_bytes())==source['source_sha256']
        p=d.pefile.PE(source['source']);assert p.get_data(start,15)==old
        entries.append(dict(module=module,source=source['source'],source_sha256=source['source_sha256'],rva=start,interior_rva=start+5,
            original=old.hex(),alternative=new.hex(),entry_proof=mainproof,interior_arbitrary=interior,interior_precondition=constrained,
            minimal_full_state_condition='ECX == 0x81',necessity_result=necessary,necessity_query=str(path),
            purpose='CPU multiplication reliability/stepping diagnostic: replacing the observed MUL with a predicted result removes its probe.',
            production_approved=False,admission='REJECT_HARDWARE_DIAGNOSTIC_UNLESS_AN_INDEPENDENT_SAFE_PROFILE_AND_PURPOSE_PROOF_IS_PROVIDED'))
    windows.append(dict(name='constant-MUL-129-user15',old=old.hex(),alternatives=[dict(new=new.hex(),proof=mainproof,construction='USER_CONSTANT_FOLD_15_BYTES')],
        source_sites=[dict(module=e['module'],rva=e['rva']) for e in entries],diagnostic_not_integrable=True))
    # Another materialization variant illustrates the cycles/bytes frontier; it
    # is no more acceptable as a hardware diagnostic replacement.
    short=d.asm('mov ecx,0x81;mov eax,0x0fe7a000;xor edx,edx;mov dl,2;cmp edx,edx',0)
    pshort=prove(old,short,'constant-fold-xor-dl');assert pshort['proved']
    windows[0]['alternatives'].append(dict(new=short.hex(),proof=pshort,construction='CONSTANT_XOR_LOW_BYTE'))
    for name,rva,coefficient,dst in [('kernel32-negative10',317730,-10,'edx'),('kernel32-negative100',317606,-100,'ecx')]:
        row=next(r for r in prior if r['module']=='kernel32.dll' and r['rva']==rva);original=bytes.fromhex(row['original'])
        instructions=s.m.instructions(original);suffix=b''.join(bytes(i.bytes) for i in instructions[2:])
        programs,nodes=dp.coefficient_programs(dst,'eax',32,coefficient,0,max_nodes=18000)
        alternatives=[]
        # Include alternative schedules deliberately; DP ranking is a search
        # hint, never an excuse to prune a useful measured bytes/cycles point.
        extra=['lea '+dst+',[eax+eax*4];add '+dst+','+dst+';neg '+dst] if coefficient==-10 else [
            'lea '+dst+',[eax+eax*4];lea '+dst+',['+dst+'+'+dst+'*4];shl '+dst+',2;neg '+dst,
            'lea '+dst+',[eax+eax*4];neg '+dst+';lea '+dst+',['+dst+'+'+dst+'*4];shl '+dst+',2']
        programs+= [d.asm(text,0) for text in extra]
        for code in dict.fromkeys(programs):
            alternative=code+suffix
            proof=prove(original,alternative,name+'-'+d.sha(alternative)[:16])
            if proof['proved']:alternatives.append(dict(new=alternative.hex(),proof=proof,construction='COEFFICIENT_DP_OR_SIGNED_CHAIN',assembly=asm(alternative)))
        assert alternatives
        windows.append(dict(name=name,old=original.hex(),alternatives=alternatives,source_sites=[dict(module=r['module'],rva=r['rva'],source_sha256=r['source_sha256']) for r in prior if r['module']=='kernel32.dll' and r['rva']==rva],
            search_nodes=nodes,all_GPR_and_final_flags=True,additional_data_accesses=0,production_approved=False))
    row=next(r for r in prior if r['module']=='ntoskrnl.exe' and r['rva']==0x15cb2)
    original=bytes.fromhex(row['original']);prefix=d.asm('lea esi,[edi+edi-1];mov eax,edi',0)
    condition=z.And(z.BitVec('esi',32)==2*z.BitVec('edi',32)-1,z.BitVec('eax',32)==z.BitVec('edi',32))
    codes=[
        'lea eax,[edi+edi*8];sub eax,edi;sub eax,edi;shl eax,2;lea esi,[eax+eax-28];cmp esi,eax',
        'mov eax,edi;shl eax,3;sub eax,edi;shl eax,2;lea esi,[eax+eax-28];cmp esi,eax',
        'lea eax,[edi*8];sub eax,edi;shl eax,2;lea esi,[eax+eax-28];cmp esi,eax',
        'lea eax,[edi+edi*8];neg eax;add eax,edi;add eax,edi;neg eax;shl eax,2;lea esi,[eax+eax-28];cmp esi,eax']
    alts=[];rejects=[]
    for text in codes:
        alternative=d.asm(text,0);proof=prove_by_definitions(original,alternative,'twice28-conditioned-'+d.sha(alternative)[:16],
            [('esi',2*z.BitVec('edi',32)-1),('eax',z.BitVec('edi',32))])
        unconditional=prove(original,alternative,'twice28-arbitrary-'+d.sha(alternative)[:16])
        assert proof['proved'] and unconditional['result']=='sat'
        complete=prove_by_definitions(prefix+original,prefix+alternative,'twice28-with-definitions-'+d.sha(alternative)[:16]);assert complete['proved']
        alts.append(dict(new=(prefix+alternative).hex(),proof=complete,construction='SHARED_28X_WITH_PROVED_ORIGINAL_DEFINITIONS',
            conditional_slice_proof=proof,assembly=asm(prefix+alternative)))
        rejects.append(dict(new=alternative.hex(),unconditional=unconditional))
    windows.append(dict(name='ntoskrnl-twice28-with-definitions',old=(prefix+original).hex(),alternatives=alts,
        source_sites=[dict(module='ntoskrnl.exe',rva=0x15cb2,source_sha256=row['source_sha256'])],
        original_spill_between_definitions_and_slice=dict(rva=0x15caf,assembly='mov dword ptr [ebp-0x14],esi',unchanged=True,
            excluded_common_memory_from_register_slice_measurements=True),
        precondition=condition.sexpr(),unconditional_rejections=rejects,production_approved=False))
    for w in windows:
        w['original_bytes']=len(bytes.fromhex(w['old']));w['original_assembly']=asm(bytes.fromhex(w['old']))
        for alt in w['alternatives']:
            alt['bytes']=len(bytes.fromhex(alt['new']));alt['code_bytes_delta']=w['original_bytes']-alt['bytes']
    s.v.dump(O/'target-proofs.json',dict(status='PASS',kernel_fold=entries,windows=windows,
        lab_only=True,all_final_GPR_bits=256,all_six_arithmetic_flags_checked=True,
        other_EFLAGS_bits_unchanged_by_all_instructions=True,strict_boundary_identity_required=False,ISO_changes=0,production_approved=0))
    print('V56 TARGET PROOFS PASS',len(windows),'families;',sum(len(w['alternatives']) for w in windows),'alternatives',flush=True)

if __name__=='__main__':main()
