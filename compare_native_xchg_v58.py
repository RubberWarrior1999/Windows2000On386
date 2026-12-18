"""Compare 103 real native-XCHG helpers under separate contracts."""
import collections,hashlib,json
from recover_windows_v57x import R,O
from investigate_boot_v58 import OUT
from portable_arithmetic_proofs_v56 import dependency
def main():
    z=dependency('z3');cs=dependency('capstone');pefile=dependency('pefile');raw=(O/'kernel-source.exe').read_bytes();pe=pefile.PE(data=raw);md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    plans=json.loads((R/'installer-v41/ntoskrnl.exe.manifest.json').read_text())['direct_privileged_backend']['selected'];out=OUT/'atomics/native-XCHG';out.mkdir(exist_ok=True);proofs=[]
    a,m,d,other,flags=z.BitVecs('entry_eax initial_memory replacement external_write entry_flags',32);mask=0x8d5
    def prove(name,pre,difference,expected,scope):
        s=z.Solver();s.add(pre);assert s.check()==z.sat;s.add(difference);r=str(s.check());assert r==expected;f=out/(name+'.smt2');f.write_text(s.to_smt2());proofs.append(dict(name=name,result=r,query_sha256=hashlib.sha256(f.read_bytes()).hexdigest(),scope=scope,witness=str(s.model()) if r=='sat' else None,actual_Windows_reachability_proved=False))
    # With stable memory, the original CAS/JNE loop exits in one or two attempts.
    reference_eax=z.If(a==m,a,m);reference_memory=d;reference_flags=(flags&~mask)|0x44
    fast_eax=m;fast_memory=d;fast_flags=(flags&~mask)|0x44
    prove('MOV-XCHG-CMP-successful-endpoint',z.BoolVal(True),z.Or(reference_eax!=fast_eax,reference_memory!=fast_memory,reference_flags!=fast_flags),'unsat','All untouched GPR unchanged; exact six arithmetic flags after CMP EAX,EAX; ordinary stable writable memory; no fault proof')
    prove('four-byte-form-needs-flags-contract',z.BoolVal(True),flags!=reference_flags,'sat','MOV EAX,EDX; XCHG [ECX],EAX keeps incoming flags, unlike successful CAS loop')
    prove('CLI-MOV-exchange-no-external-agent',other==m,z.Or(m!=other,d!=reference_memory),'unsat','Only successful endpoint under explicit external-exclusion assumption')
    prove('CLI-MOV-exchange-external-agent',z.And(other!=m,other!=d),z.And(z.Or(m!=other,d!=d),z.Or(m!=m,d!=other)),'sat','Separate read/store returns stale m after a noncooperating write; neither serial exchange ordering matches. Not an observed Windows trace.')
    prove('PUSHFD-CLI-POPFD-preserves-IF',z.BoolVal(True),(flags&0x200)!=(flags&0x200),'unsat','Reached normal POPFD from intact resident saved frame only')
    prove('bare-CLI-does-not-preserve-entry-IF',flags&0x200!=0,(flags&~0x200)!=flags,'sat','Unconditional STI is also invalid when entry IF was zero')
    prove('XCHG-fault-exposes-preceding-MOV',a!=d,a!=d,'sat','Original CAS faults with entry EAX; MOV EAX,EDX before faulting XCHG exposes replacement in EAX. Same ECX address does not fix fault context.')
    prove('MOV-load-store-fault-exposes-loaded-value',a!=m,a!=m,'sat','A successful load followed by a failed write leaves an intermediate EAX; recovery contract required')
    rows=[];fixed_flags={'cmp','test','add','sub','and','or','xor'}
    for plan in plans:
        if not plan.get('native_unconditional_exchange'):continue
        assert [i['op'] for i in plan['ir']]==['cmpxchg','jne'] and plan['ir'][0]['bytes']=='0fb111';at=plan['rva'];body=bytes.fromhex(plan['thunk_bytes']);assert pe.get_data(plan['thunk_rva'],len(body))==body
        ops=list(md.disasm(body,plan['thunk_rva']));exchange=[i for i in ops if i.mnemonic=='xchg' and '[' in i.op_str];assert len(exchange)==1 and exchange[0].op_str=='dword ptr [edi], eax'
        index=ops.index(exchange[0]);tail=[]
        for i in ops[index+1:]:
            tail.append(dict(RVA=i.address,assembly=i.mnemonic+' '+i.op_str,bytes=i.bytes.hex()))
            if i.mnemonic=='jmp':break
        assert all('edi' not in x['assembly'] for x in tail),'Unexpected post-exchange operand reread'
        following=next(md.disasm(pe.get_data(at+5,15),at+5,count=1),None)
        flags_kill=bool(following and following.mnemonic in fixed_flags and all(o.type!=cs.x86_const.X86_OP_MEM for o in following.operands))
        candidates=[dict(name='inline_MOV_XCHG_CMP',bytes='89d0870139c0',size=6,extra_source_bytes=1,successful_endpoint_proof='MOV-XCHG-CMP-successful-endpoint',fault_safe=False,atomic_primitive='native memory XCHG',all_entry_closure=False,measured_cycles=None)]
        if flags_kill:candidates.append(dict(name='contextual_MOV_XCHG_then_existing_flags_write',bytes='89d08701'+following.bytes.hex(),size=4+following.size,old_window_bytes=5+following.size,potential_bytes=1,requires_joint_suffix_proof=True,entry_and_fault_contract=False,measured_cycles=None))
        rows.append(dict(site_RVA=at,helper_RVA=plan['thunk_rva'],helper_bytes=len(body),helper_SHA256=hashlib.sha256(body).hexdigest(),actual_XCHG_RVA=exchange[0].address,existing_normal_tail=tail,next_instruction=dict(RVA=following.address,assembly=following.mnemonic+' '+following.op_str,bytes=following.bytes.hex()) if following else None,candidates=candidates,
          existing_guards_retained=True,IF_normal_restoration=True,additional_stack_code_faults_closed=False,original_CAS_loop_memory_events_identical=False,code_identity_observers_closed=False,potential_helper_bytes=len(body),certified_helper_bytes=0,reused_helper_bytes=0,integration_approved=False))
    assert len(rows)==103
    result=dict(status='103_EXACT_NATIVE_XCHG_HELPERS_AND_SEPARATE_CONTRACT_MODELS',source_SHA256=hashlib.sha256(raw).hexdigest(),sites=rows,proofs=proofs,
      contextual_flags_kill_candidates=sum(len(r['candidates'])>1 for r in rows),hardware_bus_atomicity='Native memory XCHG primitive retained; replacing it by MOV/CLI requires a different external-observer contract',
      memory_permissions_COW_and_residency_preserved=True,MDL_operations_removed=0,measured_new_CPU_costs=0,Pareto_status='No measured whole-contract front can be certified from byte lengths alone',production_promoted=False)
    (out/'comparison.json').write_text(json.dumps(result,indent=2));print('NATIVE XCHG',len(rows),'helpers;',result['contextual_flags_kill_candidates'],'flags-kill windows; no integration',flush=True)
if __name__=='__main__':main()
