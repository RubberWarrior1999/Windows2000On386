"""Admit RAM evidence and compare paired elapsed QPC ticks against A/A noise."""
import json,statistics
from perf_storage_v59 import R,sha
from storage_budget_v66 import OUT


def main():
    case=OUT/'msvcrt-integration-r2/run02';build=json.loads((case.parent/'build.json').read_text());rows=[]
    for path in sorted(case.glob('checkpoint-*.json')):
        record=json.loads(path.read_text());assert record['source_payload_SHA256']==build['exe_sha256']
        assert record['all_RAM_record_checksums_valid'] and len(record['images'])==2 and all(x['matches'] for x in record['images'])
        assert record['actual_CPU']['family']=='am386dx' and record['actual_CPU']['hz']==40000000
        r=record['rows'];phase=record['phase']['values'];load=r[0]
        assert load['n'] and load['mismatches'] and load['n']!=load['mismatches']
        assert load['field12']==load['field13']==0 and load['field8']==load['field10'] and load['field9']==load['field11']
        assert r[1]['n']==65536 and r[1]['mismatches']==0
        assert all(x['n']==4096 and x['mismatches']==0 for x in r[2:6]) and len({x['field4'] for x in r[2:6]})==4
        assert all(x['n']==2 and x['mismatches']==0 and x['field4']==x['field5']==1 for x in r[6:9])
        assert r[8]['field6']==r[8]['field7']==1 and r[9]['n']==8 and r[9]['mismatches']==0
        item=dict(checkpoint=record['number'],phase=phase[1],source_receipt_SHA256=sha(path),
            process_creation=phase[5:7],process_PID=phase[2],failures=phase[7],helper_pairs=65536+4*4096,
            DLL_bases=[load['n'],load['mismatches']],functional_and_API_fault_debug_concurrency_passed=True,
            restart_event_evidence=dict(latest6006=phase[11],latest6005=phase[12],baseline6006=phase[13],baseline6005=phase[14],passed=phase[15]==1))
        if phase[1] in (4,3) and r[12]['kind']==6:
            frequency=r[10]['n'];assert frequency>0 and r[10]['mismatches']==0
            timing=[]
            for n in (64,256,1024):
                pairs={0:[],1:[]}
                for x in r[12:48]:
                    if x['n']!=n:continue
                    assert x['kind']==6 and x['mismatches'] in (0,1) and x['field4'] in (0,1) and x['field5']==65535
                    durations=[x['field'+str(i)] for i in range(6,10)]
                    a,b=([0,3],[1,2]) if not x['field4'] else ([1,2],[0,3])
                    effect=(sum(durations[i] for i in a)-sum(durations[i] for i in b))/2/n
                    pairs[x['mismatches']].append(dict(order='ABBA' if not x['field4'] else 'BAAB',ticks_per_call=effect,durations=durations))
                assert all(len(pairs[k])==6 and sum(x['order']=='ABBA' for x in pairs[k])==3 for k in (0,1))
                pad=4/n;aa=max(abs(x['ticks_per_call'])+pad for x in pairs[1]);ab=[x['ticks_per_call'] for x in pairs[0]]
                timing.append(dict(n=n,AA_noise_envelope_ticks_per_call=aa,AB_interval_ticks_per_call=[min(ab)-pad,max(ab)+pad],
                    AB_median_saved_ticks_per_call=statistics.median(ab),AB_median_saved_reported_QPC_us=statistics.median(ab)/frequency*1e6,
                    exceeds_AA_envelope=min(ab)-pad>aa,all_pairs=pairs,quantization_padding_ticks_per_call=pad))
            item.update(QPC_frequency_reported=frequency,timing=timing,all_loads_exceed_AA=all(x['exceeds_AA_envelope'] for x in timing),
                cost_scope='Elapsed QPC for same compiled C caller, inputFFFF, same page offset,3loads; not exclusive CPU cycles or whole Windows speedup')
        rows.append(item)
    complete=[x['phase'] for x in rows]==[2,4,2,3] and rows[-1]['restart_event_evidence']['passed'] and rows[0]['process_creation']!=rows[-1]['process_creation']
    result=dict(status='ACTUAL_PRIVATE_DLL_FUNCTIONAL_PASS_RESTART_PENDING' if not complete else 'ACTUAL_PRIVATE_DLL_TWO_BOOT_VALIDATION',
        evidence=rows,clean_restart_completed=complete,global_storage_stability_certified=False,system_MSVCRT_replaced=False,
        scope='Exact WIN9XUPG MSVCRT helper in two explicitly loaded private DLLs; no system-wide deployment',production_promoted=False)
    (case/'analysis.json').write_text(json.dumps(result,indent=2));print(result['status'])
    for x in rows:
        print('phase',x['phase'],'failures',x['failures'],'DLLs',[hex(v) for v in x['DLL_bases']])
        for row in x.get('timing',[]):print(row['n'],'saved_us',round(row['AB_median_saved_reported_QPC_us'],6),'AA_qualified',row['exceeds_AA_envelope'])


if __name__=='__main__':main()
