"""Inventory flag-stack roles and conservative IF flow in exact helper CFGs.

This is not a stack-fault, asynchronous-observer or all-interior-entry proof.
In particular, local redundancy is never authority to remove a critical section.
"""
import collections,json
from perf_storage_v59 import R,OUT,sha
from portable_arithmetic_proofs_v56 import dependency

def analyze(ops,cs):
    by={i.address:i for i in ops};edges={};incoming=collections.defaultdict(set);unknown=[]
    for i in ops:
        nxt=i.address+i.size
        if i.group(cs.CS_GRP_RET):targets=[]
        elif i.group(cs.CS_GRP_JUMP):
            if i.operands[0].type!=cs.x86_const.X86_OP_IMM:
                unknown.append(i.address);targets=[]
            else:targets=[i.operands[0].imm]+([] if i.mnemonic=='jmp' else [nxt])
        elif i.group(cs.CS_GRP_CALL):
            if i.operands[0].type!=cs.x86_const.X86_OP_IMM or i.operands[0].imm!=nxt:unknown.append(i.address)
            targets=[nxt]
        else:targets=[nxt]
        edges[i.address]=[t for t in targets if t in by]
        for t in edges[i.address]:incoming[t].add(i.address)
    roles={};records=[]
    for n,i in enumerate(ops):
        if i.mnemonic not in ('pushfd','popfd'):continue
        prev=ops[n-1] if n else None;after=ops[n+1] if n+1<len(ops) else None
        p2=ops[n-2] if n>1 else None
        # Adjacency alone cannot justify a restored value: reject interior edges.
        unique_prev=prev is not None and incoming[i.address]=={prev.address}
        masked=(i.mnemonic=='popfd' and unique_prev and p2 is not None
            and incoming[prev.address]=={p2.address} and p2.mnemonic=='push'
            and p2.op_str=='dword ptr [ebp - 4]' and prev.mnemonic=='and'
            and prev.op_str=='dword ptr [esp], 0xfffffcff')
        if i.mnemonic=='pushfd':
            role='OUTER_IF_SAVE' if after and after.mnemonic=='cli' else 'ARITHMETIC_CAPTURE' if after and after.mnemonic=='pop' else 'REGISTER_HELPER_FLAGS_SAVE'
        else:
            role='MASKED_ARITHMETIC_INPUT_IF_TF_ZERO' if masked else 'OUTER_IF_RESTORE' if unique_prev and prev.mnemonic=='popal' else 'REGISTER_HELPER_FLAGS_RESTORE' if unique_prev and after and after.mnemonic=='ret' else 'UNRESOLVED_RESTORE'
        roles[i.address]=role
        records.append(dict(RVA=i.address,bytes=i.bytes.hex(),instruction=i.mnemonic,role=role,predecessors=sorted(incoming[i.address]),next_instruction=after.mnemonic+' '+after.op_str if after else None,local_following_full_arithmetic_overwrite=bool(masked and after and after.mnemonic=='cmp'),removal_approved=False))
    states=collections.defaultdict(set);queue=[(ops[0].address,'ENTRY')]
    while queue:
        pc,state=queue.pop()
        if state in states[pc]:continue
        states[pc].add(state);i=by[pc]
        if i.mnemonic=='cli':state='0'
        elif i.mnemonic=='sti':state='1'
        elif i.mnemonic=='popfd':
            # The arithmetic mask is local and source-bound; outer stack origin
            # remains the separate v58 CFG/journal proof, not assumed here.
            state='0' if roles.get(pc)=='MASKED_ARITHMETIC_INPUT_IF_TF_ZERO' else 'UNKNOWN'
        elif pc in unknown:state='UNKNOWN'
        for target in edges[pc]:queue.append((target,state))
    for item in records:item['IF_before_from_helper_entry']=sorted(states[item['RVA']])
    return dict(flag_instructions=records,unresolved_edges=unknown,entry=ops[0].address,entry_scope='Exact helper entry only; foreign/interior entries require separate closure')

def main():
    cs=dependency('capstone');pe=dependency('pefile');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    source=R/'reports/performance-v58/atomics/reachable-contracts.json';prior=json.loads(source.read_text())
    image=R/'reports/performance-v57/extension/windows-recovery/kernel-source.exe';assert sha(image)==prior['image_sha256'];p=pe.PE(str(image));rows=[]
    for old in prior['rows']:
        raw=b''.join(bytes.fromhex(i['bytes']) for i in old['assembly']);assert p.get_data(old['helper_RVA'],len(raw))==raw
        ops=list(md.disasm(raw,old['helper_RVA']));assert sum(i.size for i in ops)==len(raw)
        row=analyze(ops,cs);row.update(site_RVA=old['site_RVA'],helper_SHA256=old['helper_sha256'],previous_normal_IF_proof=old['IF']['preserved_on_all_modeled_normal_exits']);rows.append(row)
    counts=collections.Counter(i['role'] for r in rows for i in r['flag_instructions']);totals=collections.Counter(i['instruction'] for r in rows for i in r['flag_instructions']);assert totals=={'pushfd':897,'popfd':1000}
    candidates=[dict(site_RVA=r['site_RVA'],**i) for r in rows for i in r['flag_instructions'] if i['local_following_full_arithmetic_overwrite']]
    report=dict(status='EXACT_FLAGS_ROLE_INVENTORY_NOT_DELETION_CERTIFICATE',image_SHA256=sha(image),input_SHA256=sha(source),counts=dict(counts),totals=dict(totals),rows=rows,local_CMP_candidates=candidates,certified_redundant_saves=0,bytes_certified=0,production_promoted=False,
        obligations=['Caller and interior-entry closure','Full non-arithmetic EFLAGS equivalence','Stack/memory faults and restart','Operand/frame non-alias','NMI/DMA and asynchronous observers','Complete-path measured benefit'],
        method='Actual CLI/POPF instructions define IF boundaries; phase markers do not. Arithmetic capture is not an IF save. INC/DEC retain CF and cannot discard their input flags.',
        R9_method_sources=[dict(path=str(f),SHA256=sha(f)) for f in [R.parent/'486-optimization-lab/if_intervals_r9.py',R.parent/'486-optimization-lab/audit_if_paths_r9.py'] if f.exists()])
    target=OUT/'atomics/flags-role-audit.json';assert not target.exists();target.write_text(json.dumps(report,indent=2));print(json.dumps(dict(counts=counts,totals=totals,CMP_candidates=len(candidates),certified_bytes=0)),flush=True)

if __name__=='__main__':main()
