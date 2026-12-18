"""Close fixture bookkeeping without upgrading open OS contracts."""
import collections,json
from perf_storage_v59 import R,OUT as STORE,sha
from recover_windows_v57x import FAT16
from portable_arithmetic_proofs_v56 import dependency

def main():
    folder=R/'reports/performance-v63/profile-workload';case=STORE/'windows/v63-profile-b1';data=json.loads((case/'result.json').read_text());build=json.loads((folder/'build.json').read_text());startup=next(p for p in data['binary_drift'] if p.endswith('/B43PROBE.EXE'))
    assert data['after'][startup]==build['exe_sha256']
    expected={startup,'/P63RES.EXE'};unexpected=sorted(set(data['binary_drift'])-expected);assert not unexpected
    fs=FAT16(case/'vm/disk.img')
    try:raw=fs.content('/P63RES.EXE')
    finally:fs.close()
    pe=dependency('pefile').PE(data=raw);resources=[]
    for kind in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        for name in kind.directory.entries:
            for lang in name.directory.entries:
                blob=lang.data.struct;resources.append(dict(type=kind.id,name=str(name.name),lang=lang.id,bytes=pe.get_data(blob.OffsetToData,blob.Size)))
    expected_data=bytes((17*j+7)&255 for j in range(50));assert any(x['type']==10 and x['name']=='V63_NAME' and x['lang']==0x409 and x['bytes']==expected_data for x in resources)
    vga_path=R/'reports/performance-v63/paged-VGA-perf-v63-profile-b1.json';vga=json.loads(vga_path.read_text());assert vga['all13']
    win=dependency('pefile').PE(str(R/'reports/performance-v62/active/win32k.sys'));win.relocate_image(0xa0000000);export=next(x for x in win.DIRECTORY_ENTRY_EXPORT.symbols if x.name==b'EngQuerySystemAttribute')
    queries=[dict(target=x['query_target'],target_matches_exact_export=x['query_target']==0xa0000000+export.address,prefix_matches=x['query_prefix']==win.get_data(export.address,12).hex()) for x in vga['observations']];assert all(x['target_matches_exact_export'] and x['prefix_matches'] for x in queries)
    counts=json.loads((folder/'all-target-counts.json').read_text());logical={x['id']:x for x in counts};pairs=[dict(site_RVA=logical[n]['RVA'],branch_entries=logical[n]['byte_matches'],helper_entries=logical[n+2]['byte_matches']) for n in range(0,1491,3)]
    assert all(x['branch_entries']==x['helper_entries'] for x in pairs)
    rows=json.loads((folder/'attributed-opcode-rows.json').read_text());counter=json.loads((folder/'counters.json').read_text())
    correction=dict(receipt_files=[dict(path=str(p),SHA256=sha(p)) for p in (R/'reports/performance-v63/active-synthesis').glob('receipt-*.json')],ambiguous_old_field='new_discoveries_not_deduplicated_against_v62',interpretation='No unique-discovery union was computed. The KERNEL32 window rediscovered here was already present in v62.',new_unique_certified_candidates=0)
    report=dict(functional_workload_PASS='V63 PROFILE WORKLOAD PASS' in data['log'],fixture_changes=sorted(expected),unexpected_executable_component_drift=unexpected,executable_files_before=len(data['before']),executable_files_after=len(data['after']),last_resource_payload_verified=True,VGA_query_export_checks=queries,VGA_report_SHA256=sha(vga_path),helper_branch_pairs=pairs,all497_pair_counts_equal=True,active_helper_entries=sum(x['helper_entries']>0 for x in pairs),helper_call_frequency=sum(x['helper_entries'] for x in pairs),branch_counts_are_same_calls_not_additional_operations=True,
        context_slot_exhaustions=sum(x['overflow'] for x in counts),hit_counters_did_not_drop_on_context_slot_exhaustion=True,complete_per_process_target_attribution=False,
        unreadable_opcode_scans=sum(g['unreadable'] for g in counter['groups']),captured_UD_deliveries=sum(x['UD'] for x in rows),all_UD_deliveries_certified=False,
        Ring3_pending_return_rows=sum(bool(x['pending']) for x in rows if x['cpl']==3),R0_pending_flag_is_not_a_stuck_handler_certificate=True,
        lemma_search_scope_correction=correction,global_performance_gain_measured=False,production_promoted=False)
    out=folder/'validation.json';assert not out.exists();out.write_text(json.dumps(report,indent=2));print('PROFILE_VALIDATED',len(data['before']),'unexpected component drift',len(unexpected),'VGA query',all(x['prefix_matches'] for x in queries),'active helpers',report['active_helper_entries'])
if __name__=='__main__':main()
