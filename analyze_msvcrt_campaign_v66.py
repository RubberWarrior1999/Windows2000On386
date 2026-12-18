"""Admit source-bound R4 checkpoints; retain every matched timing observation."""
import json
import statistics
from pathlib import Path
from perf_storage_v59 import sha
from storage_budget_v66 import OUT
from reset_private_slot_v66 import SLOT
from recover_windows_v57x import FAT16
from investigate_windows_v57x import hive
from audit_fat_ownership_v66 import audit


def field(row, number):
    return row['field'+str(number)]


def timing(rows,timing_input=65535):
    clock=rows[10]
    assert clock['kind']==5 and clock['n']==1193182 and clock['mismatches']==0
    assert [field(clock,i) for i in (4,5,7)]==[0x80,2,1]
    assert rows[11]['kind']==7 and rows[11]['n']==512 and rows[11]['mismatches']==0
    expected=field(clock,11)
    loads=[]
    assert len(rows[12:])==36
    for n in (16384,65536,262144):
        pairs={0:[],1:[]}
        for row in rows[12:]:
            if row['n']!=n:
                continue
            aa=row['mismatches'];order=field(row,4)
            assert row['kind']==6 and aa in (0,1) and order in (0,1) and field(row,5)==timing_input
            assert field(row,30)==(0xf if aa else (0x906 if order else 0x609))
            legs=[]
            for leg in range(4):
                k=10+5*leg
                start=field(row,k)+(field(row,k+1)<<32)
                end=field(row,k+2)+(field(row,k+3)<<32)
                assert 0<=end-start<1<<32 and end-start==field(row,6+leg)
                assert field(row,k+4)==(expected*n)&0xffffffff
                legs.append(dict(start_QPC=start,end_QPC=end,duration=end-start,sum=field(row,k+4)))
            assert all(legs[i]['end_QPC']<=legs[i+1]['start_QPC'] for i in range(3))
            a,b=([0,3],[1,2]) if not order else ([1,2],[0,3])
            effect=(sum(legs[i]['duration'] for i in a)-sum(legs[i]['duration'] for i in b))/2/n
            pairs[aa].append(dict(row_id=row['id'],order='BAAB' if order else 'ABBA',legs=legs,
                                 saved_ticks_per_call=effect,epoch_mask=field(row,30)))
        assert all(len(pairs[k])==6 and sum(p['order']=='ABBA' for p in pairs[k])==3 for k in (0,1))
        pad=4/n
        noise=max(abs(p['saved_ticks_per_call']) for p in pairs[1])+pad
        effects=[p['saved_ticks_per_call'] for p in pairs[0]]
        interval=[min(effects)-pad,max(effects)+pad]
        loads.append(dict(n=n,AA_noise_envelope_ticks_per_call=noise,AB_interval_ticks_per_call=interval,
                          median_saved_ticks_per_call=statistics.median(effects),
                          median_saved_elapsed_QPC_us=statistics.median(effects)*1e6/clock['n'],
                          exceeds_AA_envelope=interval[0]>noise,all_pairs=pairs,
                          quantization_padding_ticks_per_call=pad))
    # A common interval is a conservative check for load-independent per-call savings.
    common=[max(r['AB_interval_ticks_per_call'][0] for r in loads),
            min(r['AB_interval_ticks_per_call'][1] for r in loads)]
    return dict(loads=loads,QPC_frequency=clock['n'],subject_VA=field(clock,6),x87_control_word=field(clock,12),
                all_loads_exceed_AA=all(r['exceeds_AA_envelope'] for r in loads),
                common_per_call_interval=common,common_interval_nonempty=common[0]<=common[1],
                scope=('Elapsed QPC, real _controlfp(0,0) query, actual x87 CW' if timing_input==0 else 'Elapsed QPC, helper inputFFFF')+'; same private loaded DLL mapping and caller,pinned pages; no exclusive cycles or whole-system benefit')


def functional(rows):
    load=rows[0]
    return bool(load['n'] and load['mismatches'] and load['n']!=load['mismatches']
        and field(load,12)==field(load,13)==0 and field(load,8)==field(load,10) and field(load,9)==field(load,11)
        and rows[1]['n']==65536 and rows[1]['mismatches']==0
        and all(r['n']==4096 and r['mismatches']==0 for r in rows[2:6])
        and len({field(r,4) for r in rows[2:6]})==4
        and all(r['n']==2 and r['mismatches']==0 and field(r,4)==field(r,5)==1 for r in rows[6:9])
        and field(rows[8],6)==field(rows[8],7)==1 and rows[9]['n']==8 and rows[9]['mismatches']==0)


def stability(row):
    errors={str(i):field(row,i) for i in (15,17,19,20,22,26)}
    counts={str(i):field(row,i) for i in (14,16,18,21,24,25,27)}
    passed=not any(errors.values()) and all(counts[str(i)]>0 for i in (14,16,18,24,25))
    passed=passed and counts['21']==1 and counts['27']>=60000
    return dict(passed=passed,error_fields=errors,count_fields=counts,
                scope='Real x87 rounding,1MiB allocate/fill/read/free,guest desktop GDI,Win32 events,hidden CMD and exact file output')


def main():
    case=OUT/'msvcrt-integration-r6/run01'
    build=json.loads((case.parent/'build.json').read_text())
    assert sha(Path(build['executable']))==build['exe_sha256']
    stages=[]
    for path in sorted(case.glob('checkpoint-*.json')):
        record=json.loads(path.read_text());phase=record['phase']['values'];rows=record['rows']
        assert record['source_payload_SHA256']==build['exe_sha256']
        assert record['all_RAM_record_checksums_valid'] and len(record['images'])==2 and all(x['matches'] for x in record['images'])
        assert record['actual_CPU']['family']=='am386dx' and record['actual_CPU']['hz']==40000000
        stage=dict(number=record['number'],phase=phase[1],phase_values=phase,source_receipt_SHA256=sha(path),
                   process_creation=phase[5:7],failures=phase[7],functional_passed=functional(rows),
                   stored48_exact=record['raw_disk'].get('all_expected_files_exact',False),
                   DLL_bases=[rows[0]['n'],rows[0]['mismatches']])
        if phase[1] in (3,4):
            assert field(rows[10],6)==rows[0]['n']+build['public_API_RVA']
            stage.update(timing=timing(rows,build['timing_input']),stability=stability(rows[0]))
        stages.append(stage)
    result=dict(status='PARTIAL_CHECKPOINTS_ONLY',stages=stages,production_promoted=False,
                system_MSVCRT_replaced=False,private_scope='Explicit private WIN9XUPG DLL helper and its public control APIs',
                certified_whole_Windows_savings=None,actual_binary_size_reduction=0,
                dead_code_bytes=13,bytes_assigned=0,bytes_reused=0)
    final=case/'result.json'
    if final.exists():
        host=json.loads(final.read_text())
        complete=([s['phase'] for s in stages]==[2,4,2,3]
                  and stages[0]['process_creation']!=stages[-1]['process_creation']
                  and stages[-1]['phase_values'][15]==1 and host['clean_Windows_restart_observed'])
        fs=FAT16(SLOT/'disk.img')
        try:
            ownership=audit(fs)
            hives={name:hive(fs.content('/WINNT.1/SYSTEM32/CONFIG/'+name)) for name in ['SYSTEM','SOFTWARE','SAM','SECURITY','DEFAULT']}
            private_files=[dict(path=e['path'],expected_SHA256=e['SHA256'],
                                actual_SHA256=__import__('hashlib').sha256(fs.content(e['path'])).hexdigest())
                           for e in build['extra_files']]
        finally:
            fs.close()
        storage=(host['Windows_clean_shutdown_certified'] and host['post_close_disk']['all_expected_files_exact']
                 and not ownership['crosslinked_clusters'] and not ownership['short_chains'] and ownership['FAT_copies_equal']
                 and not ownership['orphan_allocated_clusters'] and not ownership['owned_clusters_marked_free'] and not ownership['invalid_cluster_links']
                 and all(h['valid_header'] and h['all_bins_contiguous'] for h in hives.values())
                 and all(f['expected_SHA256']==f['actual_SHA256'] for f in private_files))
        semantic=complete and all(s['functional_passed'] and s['failures']==0 and s['stored48_exact'] for s in stages)
        campaigns=[s for s in stages if 'timing' in s]
        stability_ok=len(campaigns)==2 and all(s['stability']['passed'] for s in campaigns)
        matched_boot_frames=len(campaigns)==2 and len({(s['timing']['QPC_frequency'],s['timing']['subject_VA'],s['timing']['x87_control_word']) for s in campaigns})==1
        cost_ok=matched_boot_frames and all(s['timing']['all_loads_exceed_AA'] and s['timing']['common_interval_nonempty'] for s in campaigns)
        result.update(status='PRIVATE_CAMPAIGN_VALIDATED_COST_QUALIFIED' if semantic and storage and stability_ok and cost_ok
                      else 'PRIVATE_CAMPAIGN_COMPLETED_WITH_OPEN_GATES',
                      clean_restart=complete,functional_passed=semantic,storage_passed=storage,
                      stability_passed=stability_ok,cost_qualified=cost_ok,independent_boot_frames_match=matched_boot_frames,
                      all_file_directory_ownership=ownership,active_registry_hives=hives,private_files=private_files,
                      host_result_SHA256=sha(final))
    (case/'campaign-analysis.json').write_text(json.dumps(result,indent=2))
    print(result['status'],flush=True)
    for s in stages:
        print('phase',s['phase'],'functional',s['functional_passed'],'failures',s['failures'],flush=True)
        if 'timing' in s:
            for load in s['timing']['loads']:
                print(load['n'],'saved_elapsed_QPC_us',load['median_saved_elapsed_QPC_us'],
                      'AA_qualified',load['exceeds_AA_envelope'],flush=True)
            print('stability',s['stability']['passed'],flush=True)


if __name__=='__main__':
    main()
