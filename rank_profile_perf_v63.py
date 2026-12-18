"""Frequency priorities, with no transfer of memory or integration certificates."""
import collections,json
from perf_storage_v59 import R,sha
from portable_arithmetic_proofs_v56 import dependency

def main():
    folder=R/'reports/performance-v63/profile-workload';counts=json.loads((folder/'all-target-counts.json').read_text());rows=json.loads((folder/'attributed-opcode-rows.json').read_text())
    frequencies={x['RVA']:x['byte_matches'] for x in counts if x['module']=='ntoskrnl.exe' and x['kind']=='helper_entry'}
    context=R/'reports/performance-v59/atomics/context-SSA.json';data=json.loads(context.read_text());assert data['kernel_SHA256']=='edab541dd609761620ae407d0275887203c9ea0a12f02e410ea77e6799dfa48e'
    ranked=[dict(site_RVA=x['site_RVA'],helper_RVA=x['helper_RVA'],variant_bytes=x['variant_bytes'],observed_helper_entries=frequencies[x['helper_RVA']],source_entry_closure=x['source_entry_closure'],memory_fault_contract=x['replacement_memory_fault_contract'],instruction_fetch_contract=x['instruction_fetch_fault_contract'],integration_approved=False) for x in data['rows'] if x['variant_bytes'] in [4,5] and x['all_explored_paths_converged']]
    ranked.sort(key=lambda x:(-x['observed_helper_entries'],x['variant_bytes']))
    bypc=collections.Counter()
    for x in rows:
        if x['UD']:bypc[(x['module_by_address'],x['RVA'],x['pc'])]+=x['UD']
    hot=[]
    pefile=dependency('pefile');cs=dependency('capstone').Cs(3,4)
    for (module,rva,pc),n in bypc.most_common(12):
        item=dict(module_by_frozen_address=module,RVA=rva,pc=pc,captured_UD=n,whole_function_native_replacement_certified=False)
        path=R/'reports/performance-v62/active'/module
        if path.is_file():
            pe=pefile.PE(str(path));exports=[x for x in pe.DIRECTORY_ENTRY_EXPORT.symbols if x.name and x.address<=rva]
            if exports:
                symbol=max(exports,key=lambda x:x.address);item['preceding_export_not_function_extent_proof']=dict(name=symbol.name.decode(),RVA=symbol.address)
            item['site_instructions']=[dict(RVA=i.address,bytes=i.bytes.hex(),assembly=i.mnemonic+' '+i.op_str) for i in cs.disasm(pe.get_data(rva,20),rva)]
        hot.append(item)
    # This helper explicitly restores the original opcode on its conservative branch.
    m=json.loads((R/'installer-v41/ntoskrnl.exe.manifest.json').read_text());p=next(p for p in m['direct_privileged_backend']['selected'] if p['rva']==0x53dcd)
    decoded=[dict(RVA=i.address,bytes=i.bytes.hex(),assembly=i.mnemonic+' '+i.op_str) for i in cs.disasm(bytes.fromhex(p['thunk_bytes']),p['thunk_rva'])]
    witness=[x for x in decoded if '[ebx + 0x53dcd]' in x['assembly'] or '[ebx + 0x53dd1]' in x['assembly']]
    assert len(witness)==2
    payload=dict(context_source_SHA256=sha(context),ranked_XCHG_contexts=ranked,hot_captured_UD=hot,restored_native_site=dict(site_RVA=0x53dcd,helper_RVA=p['thunk_rva'],source_restore_stores=witness,observed_selected_branch_entries=next(x['byte_matches'] for x in counts if x['kind']=='selected_branch' and x['RVA']==0x53dcd),observed_UD=bypc[('ntoskrnl.exe',0x53dcd,0x80453dcd)],frozen_original_bytes_with_flag1_are_compatible_with_conservative_helper_fallback=True,actual_transition_sequence_not_recorded=True,not_evidence_of_WFP_disk_replacement=True),space_certified=0,space_reused=0,frequency_not_equivalence_certificate=True,accumulated_gain_certified=False,production_promoted=False)
    out=folder/'priorities.json';assert not out.exists();out.write_text(json.dumps(payload,indent=2));print('RANKED',len(ranked),'top',[(hex(x['site_RVA']),x['observed_helper_entries']) for x in ranked[:5]])
if __name__=='__main__':main()
