"""Narrow one existing site's caller contract; no new alternatives or patches."""
import hashlib
import json
from collections import deque
from pathlib import Path
from portable_arithmetic_proofs_v56 import dependency
from recover_windows_v57x import FAT16
from v67_common import BASE,OUT,sha


def main():
    prior_path=OUT.parent/'performance-v64/exact-XCHG.json'
    prior=json.loads(prior_path.read_text());site=0xaab4b
    old=next(r for r in prior['rows'] if r['site_RVA']==site)
    assert old['old']=='0fb11175fb' and old['all_GPR_and_arithmetic_flags_after_context']
    fs=FAT16(BASE/'disk.img')
    try:raw=fs.content('/WINNT.1/SYSTEM32/V66KRNL.EXE')
    finally:fs.close()
    digest=hashlib.sha256(raw).hexdigest()
    assert digest=='cbfcd8b7d0d4c2843a875af359810a2b414e4828cb067a34dc09aee3724c1f6c'
    pe=dependency('pefile').PE(data=raw);cs=dependency('capstone')
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    names={e.address:e.name.decode() for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    assert names[0xaa928]=='NtReadFile' and names[0xab4be]=='NtWriteFile'
    assert names[0x4e5b0]=='ObReferenceObjectByHandle' and names[0x77f68]=='IoFileObjectType'
    assert pe.get_data(site,5).hex()==old['old']
    lo,hi=0xaa928,0xab4be;todo=deque([lo]);instructions={};edges={};open_edges=[]
    while todo:
        pc=todo.popleft()
        if pc in instructions:continue
        assert lo<=pc<hi
        ins=next(md.disasm(pe.get_data(pc,16),pc,count=1),None);assert ins is not None
        instructions[pc]=dict(RVA=pc,bytes=ins.bytes.hex(),text=ins.mnemonic+' '+ins.op_str)
        targets=[]
        if ins.group(cs.CS_GRP_RET) or ins.mnemonic in ['int3','iret','iretd']:pass
        elif ins.group(cs.CS_GRP_JUMP):
            if ins.operands[0].type==cs.x86.X86_OP_IMM:targets.append(ins.operands[0].imm)
            else:open_edges.append(dict(RVA=pc,reason='Indirect jump not resolved'))
            if ins.mnemonic!='jmp':targets.append(pc+ins.size)
        else:targets.append(pc+ins.size)
        edges[pc]=[]
        for target in targets:
            if lo<=target<hi:edges[pc].append(target);todo.append(target)
            else:open_edges.append(dict(RVA=pc,target=target,reason='Outside selected export interval'))
    # This is an ordinary return/branch graph. Calls are opaque fallthroughs;
    # it intentionally does not pretend to model exceptions or hidden entries.
    predecessors={p:set() for p in instructions}
    for p,targets in edges.items():
        for target in targets:predecessors[target].add(p)
    nodes=set(instructions);dominators={p:({p} if p==lo else set(nodes)) for p in nodes}
    changed=True
    while changed:
        changed=False
        for p in sorted(nodes):
            if p==lo:continue
            before=set.intersection(*(dominators[q] for q in predecessors[p]))
            updated=before|{p}
            if updated!=dominators[p]:dominators[p]=updated;changed=True
    def reachable(start):
        seen=set();queue=[start]
        while queue:
            p=queue.pop()
            if p in seen:continue
            seen.add(p);queue.extend(edges.get(p,[]))
        return seen
    # Pin the actual argument setup and the success gate, rather than naming
    # a structure merely from a nearby memory offset.
    signatures={0xaa953:'33db',0xaa970:'538d45e450ff75b8ff35687f47006a01ff7508',
                0xaa983:'e8283cfaff',0xaa988:'3bc30f8c5b050000',
                0xaab27:'8b7de48b472ca8020f84970100008d474489857cffffffba010000008b8d7cffffff8b01',
                site:'0fb11175fb3bc3'}
    for address,expected in signatures.items():assert pe.get_data(address,len(bytes.fromhex(expected))).hex()==expected
    assert all(p in dominators[site] for p in [0xaa983,0xaa988,0xaa98a,0xaab27,0xaab35,0xaab3e,0xaab43])
    assert site not in reachable(0xaaeeb),'Reference-failure branch unexpectedly reaches the site'
    reverse=set();queue=[site]
    while queue:
        p=queue.pop()
        if p in reverse:continue
        reverse.add(p);queue.extend(predecessors[p])
    corridor=reachable(0xaa988)&reverse
    calls=[]
    for p in sorted(corridor):
        ins=next(md.disasm(pe.get_data(p,16),p,count=1))
        if ins.group(cs.CS_GRP_CALL):
            target=ins.operands[0].imm if ins.operands[0].type==cs.x86.X86_OP_IMM else None
            calls.append(dict(RVA=p,target=target,export=names.get(target),opaque_call=True))
    assert not any(c['export']=='ObfDereferenceObject' for c in calls)
    # Close only visible direct entries in this normal-flow model. Global
    # indirect entries and exception restart states remain separate obligations.
    assert predecessors[site+3]=={site}
    assert not any(site+i in instructions for i in [1,2,4])
    window_exports=[dict(RVA=a,name=n) for a,n in names.items() if site<=a<site+5]
    relocated_pointers=[]
    for block in pe.DIRECTORY_ENTRY_BASERELOC:
        for relocation in block.entries:
            if relocation.type==3:
                target=pe.get_dword_at_rva(relocation.rva)-pe.OPTIONAL_HEADER.ImageBase
                if site<=target<site+5:relocated_pointers.append(dict(field_RVA=relocation.rva,target_RVA=target))
    assert not window_exports and not relocated_pointers
    result=dict(status='ONE_EXISTING_XCHG_SITE_TYPED_CALLER_NORMAL_FLOW_BOUND_NOT_ADMITTED',
                analysis_source_SHA256=sha(Path(__file__)),
                source_kernel_SHA256=digest,catalog_SHA256=sha(prior_path),existing_site_RVA=site,
                historical_helper_entries=old['frequency_v63'],new_dynamic_frequency_measured=False,
                root_export=dict(name='NtReadFile',RVA=lo),normal_CFG_instruction_count=len(nodes),
                source_signatures={hex(a):b for a,b in signatures.items()},
                dominating_normal_flow=sorted(dominators[site]),open_edges=open_edges,
                reference_call=dict(RVA=0xaa983,target_RVA=0x4e5b0,
                                    exported_type_global_RVA=0x77f68,type='IoFileObjectType',
                                    requested_access=1,output_stack_offset=-0x1c,
                                    reference_failure_branch_cannot_reach_site_in_this_graph=True),
                field_dataflow=dict(object_stack_offset=-0x1c,flag_offset=0x2c,flag_mask=2,
                                   exchange_operand='referenced file object + 0x44',exchange_value=1,
                                   directly_visible_dereference_before_site=False),
                calls_on_success_corridor=calls,
                visible_entry_checks=dict(normal_loop_branch_only_to_first_instruction=True,
                    only_normal_predecessor_of_retry_JNE=site,
                    external_function_exports_inside_window=window_exports,
                    PE_HIGHLOW_relocated_pointers_into_window=relocated_pointers,
                    whole_program_indirect_entry_closure=False,
                    exception_restart_state_closure=False),
                API_contract_source='https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obreferenceobjectbyhandle',
                API_contract_scope='On success, validates the requested type and increments the returned object reference count. This graph alone does not prove every callee, exception or entry.',
                still_open=['Exception and nonlocal control-flow edges, indirect/alternate entries',
                            'Opaque callee effects and complete reference ownership through every path',
                            'Actual mapping residency, alignment, permissions, COW and fault behavior',
                            'Failed CAS transactions versus implicit-locked XCHG observers and ordering',
                            'Actual completed-operation/retry frequency and matched containing API cost',
                            'Private integrated Windows stability'],
                replacement_applied=False,global_contract_closed=False,integration_admitted=False,
                new_candidates_added=0,real_file_or_page_savings=0)
    (OUT/'existing-XCHG-NtReadFile-caller-r2.json').write_text(json.dumps(result,indent=2))
    print(result['status'],len(nodes),'normal instructions',len(calls),'opaque calls')
    return result


if __name__=='__main__':main()
