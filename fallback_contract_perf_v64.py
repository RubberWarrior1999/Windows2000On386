"""Why permanent fallback exists, and why two tempting repairs are incomplete."""
import json,struct
from perf_storage_v59 import R,sha
from portable_arithmetic_proofs_v56 import dependency

def main():
    folder=R/'reports/performance-v64';manifest=json.loads((R/'installer-v41/ntoskrnl.exe.manifest.json').read_text());p=next(x for x in manifest['direct_privileged_backend']['selected'] if x['rva']==0x53dcd)
    c=dependency('capstone').Cs(3,4);site=p['rva'];patched=b'\xe9'+struct.pack('<I',p['thunk_rva']-site-5)+b'\x90';native=bytes.fromhex(p['window_bytes'])
    old=next(c.disasm(native[3:],site+3));new=next(c.disasm(patched[3:],site+3))
    assert old.mnemonic=='inc' and new.mnemonic=='sub' and '[eax]' in new.op_str
    copied=0x2d7dff;items=manifest['items'];matches=[x for x in items if x.get('domain','kernel')=='kernel' and x['rva']==copied]
    assert not matches
    original=next(x for x in items if x.get('domain','kernel')=='kernel' and x['rva']==site)
    report=dict(source_backend_SHA256=sha(R/'direct_386_backend.py'),source_dispatcher_SHA256=sha(R/'build_kernel_386.py'),manifest_SHA256=sha(R/'installer-v41/ntoskrnl.exe.manifest.json'),
        intended_contract='Restore original bytes and original fault PC before using the exact-site #UD/#PF machinery. The helper remains slow until reload.',
        runtime_rearm_counterexample=dict(thread_A_saved_EIP=site+3,original_instruction=old.mnemonic+' '+old.op_str,after_thread_B_rearms=new.mnemonic+' '+new.op_str,new_bytes=patched[3:].hex(),unexpected_memory_write=True,single_processor_does_not_close_suspended_contexts=True),
        copied_fallback=dict(proposed_copy_RVA=copied,registered_kernel_sites_at_copy=len(matches),original_site_registered=True,original_semantics=original['op'],existing_handler_is_not_arbitrary_PC_decoder=True,new_alias_and_exception_mapping_required=True,proposal_integrated=False),
        WFP_distinction='These stores modify current code pages. They neither identify a file-writing process nor demonstrate replacement of NTOSKRNL on disk.',
        source_guard_checks_must_be_retained=True,global_MDLS_or_SFC_not_disabled=True,production_promoted=False)
    out=folder/'fallback-contract.json';assert not out.exists();out.write_text(json.dumps(report,indent=2));print('FALLBACK_COUNTEREXAMPLES_PRESERVED',old.mnemonic,new.mnemonic)
if __name__=='__main__':main()
