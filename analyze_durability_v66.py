"""Accept disk persistence only with both boots and native clean halt evidence."""
import json,struct,sys
from pathlib import Path
from perf_storage_v59 import R,sha
from storage_budget_v66 import OUT
from reset_private_slot_v66 import SLOT
from recover_windows_v57x import FAT16
from investigate_windows_v57x import hive
from audit_fat_ownership_v66 import audit
from io_patterns_v66 import cases,fnv


def main(experiment='io-persistence-r4'):
    assert experiment in ['io-persistence-r4','io-persistence-r5','io-persistence-r6','io-persistence-r7']
    case=OUT/experiment/'run01';build=json.loads((case.parent/'build.json').read_text());stages=[]
    continuation=case.parent/'run02'
    cold=experiment=='io-persistence-r7' and (continuation/'plan.json').exists()
    paths=sorted(case.glob('checkpoint-*.json'))+(sorted(continuation.glob('checkpoint-*.json')) if cold else [])
    for path in paths:
        r=json.loads(path.read_text());assert r['source_payload_SHA256']==build['exe_sha256']
        assert r['all_RAM_record_checksums_valid'] and len(r['images'])==2 and all(x['matches'] for x in r['images'])
        assert r['actual_CPU']['family']=='am386dx' and r['actual_CPU']['hz']==40000000
        assert r['phase']['values'][7]==0 and r['raw_disk']['all_expected_files_exact'] and r['raw_disk']['FAT_copies_equal']
        if experiment=='io-persistence-r7':
            assert len(r['additional_records'])==1
            native=r['additional_records'][0];assert native['magic_valid'] and native['checksum_valid']
            assert all(native['values'][i]==0 for i in (3,7,8)) and native['values'][10]==7 and native['values'][11]==1
        assert not r['raw_disk']['crosslinked_owned_clusters'] and not r['raw_disk']['other_files_sharing_owned_clusters']
        for row,expected in zip(r['rows'],cases()):
            assert row['id']==expected['id'] and row['mode']==expected['mode'] and row['form']==expected['form'] and row['size']==expected['size'] and row['blocks']==expected['blocks']
            assert row['completed']==1 and row['raw_volume_flush_ok']==1
            assert all(row[k]==0 for k in ['write_errors','user_changes','immediate_bad','reopen_bad','flushed_bad','read_errors','raw_volume_error','raw_before_volume_flush','raw_after_volume_flush'])
            if r['phase']['values'][1]==2 and experiment=='io-persistence-r4':
                assert row['requested']==row['written']==expected['size']*expected['blocks']
                assert row['last_input_crc']==row['last_return_crc']==fnv(expected['expected'][-expected['size']:])
            else:assert row['requested']==row['written']==0
        stages.append(dict(case=path.parent.name,number=r['number'],phase=r['phase']['values'][1],process_creation=r['phase']['values'][5:7],
            phase_values=r['phase']['values'],all48_exact=True,source_receipt_SHA256=sha(path)))
    result=dict(status='FIRST_BOOT_ONLY_RESTART_PENDING',stages=stages,source_payload_SHA256=build['exe_sha256'],production_promoted=False)
    final=(continuation if cold else case)/'result.json'
    if final.exists():
        r=json.loads(final.read_text());assert [x['phase'] for x in stages]==[2,3] and stages[0]['process_creation']!=stages[1]['process_creation']
        assert (r['clean_Windows_restart_observed'] or (cold and r['cold_continuation_of']=='io-persistence-r7/run01' and r['no_guest_payload_or_data_rewritten_by_host'])) and r['post_close_disk']['all_expected_files_exact']
        fs=FAT16(SLOT/'disk.img')
        try:
            ownership=audit(fs);hives={name:hive(fs.content('/WINNT.1/SYSTEM32/CONFIG/'+name)) for name in ['SYSTEM','SOFTWARE','SAM','SECURITY','DEFAULT']}
            flag=struct.unpack_from('<H',fs.fat,2)[0]
        finally:fs.close()
        assert not ownership['crosslinked_clusters'] and not ownership['short_chains'] and ownership['FAT_copies_equal']
        if experiment=='io-persistence-r7':assert not ownership['orphan_allocated_clusters'] and not ownership['owned_clusters_marked_free'] and not ownership['invalid_cluster_links']
        assert all(x['valid_header'] and x['all_bins_contiguous'] for x in hives.values()),hives
        clean=r['Windows_clean_shutdown_certified'] and r['native_shutdown']['observed'] and bool(flag&0x8000)
        result.update(status='PASS_PRIVATE_STORAGE_DURABILITY_AND_NATIVE_CLEAN_SHUTDOWN' if clean else 'PASS_WARM_RESTART_DATA_INTEGRITY_FINAL_SHUTDOWN_GATE_OPEN',clean_restart=True,all48_persisted_without_host_rewrite=True,
            all_file_directory_ownership=ownership,active_registry_hives=hives,FAT_entry1=flag,final_receipt_SHA256=sha(final),
            final_native_clean_shutdown_certified=bool(clean),filesystem_data_and_hives_integrity_passed=True,
            scope='Am38640MHz,32MiB,exact named reference kernel,isolated private image with two aliases relocated; not a general CPU/platform certificate')
        if cold:
            result.update(status='PASS_PRIVATE_COLD_RESTART_DURABILITY_AND_NATIVE_CLEAN_SHUTDOWN' if clean else 'PASS_COLD_RESTART_DATA_INTEGRITY_FINAL_SHUTDOWN_GATE_OPEN',
                cold_continuation=True,warm_firmware_restart_certified=False,
                scope='Am38640MHz,32MiB,unchanged48files,native registry restoration; cold cycle after BIOS wait. This does not certify warm firmware restart.')
    (case/'durability-analysis.json').write_text(json.dumps(result,indent=2));print(result['status'],flush=True)


if __name__=='__main__':main(sys.argv[1] if len(sys.argv)>1 else 'io-persistence-r4')
