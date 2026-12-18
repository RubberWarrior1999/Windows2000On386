"""Audit actual helper bytes; distinguish architecture models from reachability.

The output is an evidence ledger, not a claim that absence of a visible local
instruction closes global NMI/DMA, page-lifetime or exception contracts.
"""
import collections,hashlib,json
from pathlib import Path
from recover_windows_v57x import R,O
from investigate_boot_v58 import OUT
from portable_arithmetic_proofs_v56 import dependency

def sha(b):return hashlib.sha256(b).hexdigest()

def normal_if_paths(ops,cs):
    """Bounded static CFG of saved IF on normal exits, with conservative unknowns.

    Recognizes the actual PUSHFD/CLI/PUSHAD frame and masked arithmetic updates.
    Does not model a faulting instruction as reaching its following POPFD.
    """
    by={i.address:i for i in ops};start=ops[0].address;end=ops[-1].address+ops[-1].size
    todo=[(start,0,(),None,'entry')];seen=set();exits=[];unknown=[]
    while todo:
        pc,sp,slots,bp,IF=todo.pop();state=(pc,sp,slots,bp,IF)
        if state in seen:continue
        seen.add(state)
        if len(seen)>12000:unknown.append('state budget');break
        if pc not in by:
            exits.append(dict(target=pc,IF=IF,stack_delta=sp));continue
        i=by[pc];stack=dict(slots);mn=i.mnemonic;nextpc=pc+i.size
        if mn=='pushfd':sp-=4;stack[sp]=IF
        elif mn in ('pushal','pushad'):sp-=32
        elif mn in ('popal','popad'):sp+=32
        elif mn=='push':sp-=4;stack[sp]='unknown'
        elif mn=='pop':stack.pop(sp,None);sp+=4
        elif mn=='popfd':IF=stack.pop(sp,'unknown');sp+=4
        elif mn=='cli':IF='zero'
        elif mn=='sti':IF='one'
        elif mn=='mov' and i.op_str=='ebp, esp':bp=sp
        elif mn in ('mov','lea','add','sub','and','or','xor') and i.operands and i.operands[0].type==cs.x86_const.X86_OP_REG and i.reg_name(i.operands[0].reg)=='esp':
            unknown.append(hex(pc)+': unmodeled ESP write');continue
        # Stores to saved EFLAGS may only preserve IF under a proven constant mask.
        if mn not in ('lea','cmp','test') and i.operands and i.operands[0].type==cs.x86_const.X86_OP_MEM:
            op=i.operands[0];m=op.mem
            if i.reg_name(m.base)=='ebp' and bp is not None and bp+m.disp in stack and not m.index:
                key=bp+m.disp
                if mn=='and' and i.operands[1].type==cs.x86_const.X86_OP_IMM and i.operands[1].imm&0x200:pass
                elif mn=='or' and i.operands[1].type==cs.x86_const.X86_OP_IMM and not i.operands[1].imm&0x200:pass
                elif mn=='or' and i.op_str.endswith(', ecx'):
                    bounded=False
                    for j in reversed([j for j in ops if j.address<pc][-4:]):
                        if j.group(cs.CS_GRP_JUMP) or j.group(cs.CS_GRP_CALL):break
                        if any(j.reg_name(reg) in ('ecx','cx','cl','ch') for reg in j.regs_access()[1]):
                            bounded=j.mnemonic=='and' and j.op_str.startswith('ecx, ') and j.operands[1].type==cs.x86_const.X86_OP_IMM and not j.operands[1].imm&0x200
                            break
                    if not bounded:stack[key]='unknown'
                else:stack[key]='unknown'
        nxt=(sp,tuple(sorted(stack.items())),bp,IF)
        if mn=='call':
            if len(i.operands)==1 and i.operands[0].type==cs.x86_const.X86_OP_IMM and i.operands[0].imm==nextpc:
                sp-=4;stack[sp]='return';todo.append((nextpc,sp,tuple(sorted(stack.items())),bp,IF))
            else:unknown.append(hex(pc)+': callee contract required')
        elif i.group(cs.CS_GRP_JUMP):
            if i.operands[0].type!=cs.x86_const.X86_OP_IMM:unknown.append(hex(pc)+': indirect edge');continue
            todo.append((i.operands[0].imm,*nxt))
            if mn!='jmp':todo.append((nextpc,*nxt))
        elif i.group(cs.CS_GRP_RET):exits.append(dict(target='RET',IF=IF,stack_delta=sp))
        else:todo.append((nextpc,*nxt))
    return dict(states=len(seen),normal_exits=exits,unmodeled=sorted(set(unknown)),
        preserved_on_all_modeled_normal_exits=bool(exits) and not unknown and all(e['IF']=='entry' and e['stack_delta']==0 for e in exits),
        exceptional_unwinding_proved=False,scope='Static helper CFG and recognized stack-frame writes; operand/stack non-alias admission remains a separate contract')

def main():
    out=OUT/'atomics';out.mkdir(exist_ok=True);cs=dependency('capstone');pe=dependency('pefile');z=dependency('z3')
    raw=(O/'kernel-source.exe').read_bytes();assert sha(raw)=='edab541dd609761620ae407d0275887203c9ea0a12f02e410ea77e6799dfa48e'
    p=pe.PE(data=raw);m=json.loads((R/'installer-v41/ntoskrnl.exe.manifest.json').read_text());be=m['direct_privileged_backend'];md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True;rows=[]
    exports={e.address:e.name.decode(errors='replace') for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    for n,plan in enumerate(be['selected']):
        body=bytes.fromhex(plan['thunk_bytes']);assert p.get_data(plan['thunk_rva'],len(body))==body
        ops=list(md.disasm(body,plan['thunk_rva']));assert sum(i.size for i in ops)==len(body)
        assembly=[dict(RVA=i.address,bytes=i.bytes.hex(),text=i.mnemonic+' '+i.op_str) for i in ops]
        sync=[a for a,i in zip(assembly,ops) if i.mnemonic in ('pushfd','popfd','cli','sti') or i.mnemonic.startswith('lock ') or i.mnemonic=='xchg' and any(o.type==cs.x86_const.X86_OP_MEM for o in i.operands)]
        calls=[]
        for i in ops:
            if i.mnemonic=='call':
                target=i.operands[0].imm if i.operands[0].type==cs.x86_const.X86_OP_IMM else None
                calls.append(dict(RVA=i.address,target=target,symbol=exports.get(target),PIC_anchor=target==i.address+i.size))
        immediates={o.imm&0xffffffff for i in ops for o in i.operands if o.type==cs.x86_const.X86_OP_IMM}
        ir=[x['op'] for x in plan.get('ir',[])];atomic=any(x in ('xadd','cmpxchg','native_add_dead') for x in ir) or plan.get('op') in ('xadd','cmpxchg','native_add')
        locked=[a for a in sync if a['text'].startswith(('lock ','xchg '))]
        classification='NATIVE_MEMORY_XCHG_WITH_GUARDS' if plan.get('native_unconditional_exchange') else 'NATIVE_LOCKED_RMW_PRESENT' if locked else 'MULTI_INSTRUCTION_MEMORY_PROTOCOL' if atomic else 'REGISTER_OR_NON_ATOMIC_HELPER'
        checks=dict(PDE_mask_0x9b=0x9b in immediates,PTE_mask_0x61b=0x61b in immediates,physical_32MiB_limit=0x2000000 in immediates,conventional_device_hole=all(v in immediates for v in [0xa0000,0x100000]),page_boundary_0xffc=0xffc in immediates)
        irql=[a for a in assembly if 'fs:[0x24]' in a['text'] or any(t in a['text'] for t in ('cr8','0xffdff024'))]
        rows.append(dict(index=n,site_RVA=plan['rva'],helper_RVA=plan['thunk_rva'],helper_sha256=sha(body),IR_operations=ir,classification=classification,synchronization=sync,calls=calls,guard_constants=checks,
          guard_detection_scope='Decoded immediate presence; not by itself dominance or successful-admission proof',IF=normal_if_paths(ops,cs),IRQL_accesses=irql,
          caller_IRQL='NOT_PROVED_AT_ALL_ENTRIES',NMI_operand_ownership='UNKNOWN',DMA_or_shared_mapping_ownership='UNKNOWN',all_fault_paths='NOT_CERTIFIED',
          counterexample_reachability='NOT_ESTABLISHED: general architectural witnesses are not Windows executions',new_fast_path_approved=False,assembly=assembly))
    assert len(rows)==497
    predicates=['UP','CPL0','exact_PTE_format','IF_disabled','single_page','ordinary_RAM','writable','not_COW','resident_stable','code_stack_resident','NMI_excluded','DMA_excluded','noncooperating_agents_excluded','restart_safe']
    b={k:z.Bool(k) for k in predicates};complete=z.And(*b.values());pre=z.Solver();pre.add(complete);assert pre.check()==z.sat
    # Reachability is NOT inferred from satisfiability of a contract model.
    models=[]
    for omitted in ['writable','not_COW','resident_stable','NMI_excluded','DMA_excluded','restart_safe']:
        s=z.Solver();s.add(*[v for k,v in b.items() if k!=omitted]);s.add(z.Not(b[omitted]));assert s.check()==z.sat
        f=out/('contract-missing-'+omitted+'.smt2');f.write_text(s.to_smt2());models.append(dict(omitted=omitted,result='sat',query=str(f),reachable_Windows_trace=False))
    report=dict(status='497_EXACT_HELPERS_AUDITED_NO_NEW_ATOMICITY_CERTIFICATE',image_sha256=sha(raw),site_count=497,rows=rows,
      classes=dict(collections.Counter(r['classification'] for r in rows)),IF_normal_paths_proved=sum(r['IF']['preserved_on_all_modeled_normal_exits'] for r in rows),
      synchronization_counts=dict(collections.Counter(a['text'].split()[0] for r in rows for a in r['synchronization'])),
      selector=dict(RVA=be['initializer_rva'],scope='Existing CPU-family3 and processor-count1 gate; not an NMI/DMA ownership certificate'),
      architectural_models=models,source_provenance=[dict(path=str(f),sha256=sha(f.read_bytes())) for f in [R/'direct_386_backend.py',R/'rewrite_blocks_386.py',R/'build_kernel_exchange_v34.py',R/'pe_append_386.py',R.parent/'xp486-cpuid/candidate_v3_memory_backend.py']],
      reachability=dict(actual_Windows_counterexample_traces=0,NMI_DMA_excluded_at_all_sites=0,reason='Need object ownership, mapping lifetime, NMI handlers, device/DMA reachability and all caller paths; no invalidation solely from a generic interleaving'),
      XP486=dict(candidate_subset='Trusted nonpaged kernel-owned, ordinary-RAM object or already pinned stable writable mapping, exact build/mode, UP, no asynchronous observer, fault-free code/stack and proved entry/exit trap contract',
          current_backend='candidate_v3 accepts Ring3 CS=0x1b at PASSIVE_LEVEL; trusted kernel-owned subset is NOT admitted by this existing entry contract',
          potential_MDL_work_avoided=['Allocation/map/unmap for an independently lifetime-pinned mapping; never omit access/COW validation'],
          blockers=['No per-object ownership/lifetime proof for the generic Ring3 trap operand','Resident or PTE.P alone is not lifetime pinning','CLI and IRQL do not establish 64-bit bus atomicity','Existing MDL backend itself remains a draft, not a certified fallback','Fallback must run before operand access and retain original fault semantics'],
          eligible_actual_sites=0,implementation_changed=False,MDL_operations_removed=0),production_promoted=False)
    (out/'reachable-contracts.json').write_text(json.dumps(report,indent=2));print('REACHABLE CONTRACT AUDIT',report['classes'],'normal IF paths',report['IF_normal_paths_proved'],flush=True)
if __name__=='__main__':main()
