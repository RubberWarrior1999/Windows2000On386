"""Bind only the existing23 sites; retain originals until mandatory gates close."""
import hashlib,json
from v67_common import *
from recover_windows_v57x import FAT16
from portable_arithmetic_proofs_v56 import dependency

def main():
    source=R/'reports/performance-v64/exact-XCHG.json';prior=json.loads(source.read_text());assert prior['sites']==23 and prior['conditional_convergence']==21
    fs=FAT16(BASE/'disk.img')
    try:raw=fs.content('/WINNT.1/SYSTEM32/V66KRNL.EXE')
    finally:fs.close()
    assert hashlib.sha256(raw).hexdigest()=='cbfcd8b7d0d4c2843a875af359810a2b414e4828cb067a34dc09aee3724c1f6c';pe=dependency('pefile').PE(data=raw);rows=[]
    for old in prior['rows']:
        site=old['site_RVA'];assert pe.get_data(site,len(bytes.fromhex(old['old']))).hex()==old['old']
        traces=[t for c in old['following_context'].get('convergence',[]) for t in c.get('trace',[])]
        for t in traces:assert pe.get_data(t['RVA'],len(bytes.fromhex(t['bytes']))).hex()==t['bytes']
        rows.append(dict(site_RVA=site,historical_helper_entries=old['frequency_v63'],entry_count_is_completed_operations=False,source_window_and_recorded_context_still_match=True,conditional_register_flag_convergence=old['all_GPR_and_arithmetic_flags_after_context'],decision='CONDITIONAL_RETAIN_ORIGINAL' if old['all_GPR_and_arithmetic_flags_after_context'] else 'REJECT_CONTEXT_NOT_CLOSED',mandatory_open_gates=['Legitimate entries and exact object ownership/lifetime','Permissions/COW and actual Windows fault recovery','Atomicity/order/external observers, including failed CAS writes','Real containing consumer cost and stable integration'],integration_approved=False,real_file_or_page_reduction=0))
    result=dict(status='NO_EXISTING_XCHG_SITE_ADMITTED_GLOBAL_CONTRACTS_OPEN',source_catalog_SHA256=sha(source),catalog_source_SHA256=prior['source_SHA256'],repaired_reference_custom_kernel_SHA256=hashlib.sha256(raw).hexdigest(),sites=23,conditional_contexts=21,rows=rows,new_sites_added=0,originals_retained_for_all_CPU_profiles=True,no_sum_of_overlapping_variant_savings=True,no_windows_speedup_claim=True)
    (OUT/'existing-XCHG-decisions.json').write_text(json.dumps(result,indent=2));print('EXISTING_XCHG_BOUND_AND_DECIDED',len(rows),'sites, no integration',flush=True)

if __name__=='__main__':main()
