"""Pair Ring3 elapsed measurements with controls and a fresh PIT/QPC receipt."""
import collections,json,re,statistics,sys
from perf_storage_v59 import R,OUT as STORE,sha
O=R/'reports/performance-v65'

def fields(line):
    words=line.split();return {words[i]:int(words[i+1],16) for i in range(1,len(words)-1,2)}

def analyze(trial):
    folder=O/'windows'/('b'+str(trial));case=STORE/'windows'/('v65-consumer-b'+str(trial));guest=json.loads((case/'result.json').read_text());log=guest['log'];extra=json.loads((folder/'extra-logs.json').read_text())
    rows=[fields(line) for line in log.splitlines() if line.startswith('ROW ')];clock=next((fields(x) for x in log.splitlines() if x.startswith('CLOCK ')),None);pit=extra['/B63PIT.TXT'];pit_summary=next((fields(x) for x in pit.splitlines() if x.startswith('RESULT ')),None)
    pit_frequency=next((int(x.split()[1],16) for x in pit.splitlines() if x.startswith('FREQUENCY ')),None)
    groups=collections.defaultdict(list)
    for row in rows:groups[(row['level'],row['rep'],row['order'])].append(row)
    observations=[];errors=[]
    if 'V65 LAB PASS' not in log:errors.append('FUNCTIONAL_NOT_PASS')
    core_drift=[p for p in guest.get('binary_drift',[]) if '/SYSTEM32/' in p.upper()]
    if core_drift:errors.append('SYSTEM_BINARY_DRIFT')
    profile=json.loads((folder/'counters.json').read_text());actual=profile['actual_CPU']
    if actual.get('family')!='am386dx' or actual.get('hz')!=40000000 or actual.get('bus_hz')!=40000000:errors.append('UNEXPECTED_ACTUAL_CPU')
    if not clock or not clock.get('hz'):errors.append('CLOCK_MISSING')
    if not pit_summary or pit_summary.get('valid',0)<32 or pit_summary.get('violations',1)!=0 or 'V63 PIT CALIBRATION PASS' not in pit:errors.append('PIT_NOT_QUALIFIED')
    if clock and clock['hz']!=pit_frequency:errors.append('PIT_AND_USER_QPC_FREQUENCY_DIFFER')
    if len(rows)!=108:errors.append('INCOMPLETE_MEASUREMENT_ROWS')
    for key,group in groups.items():
        group.sort(key=lambda x:x['slot']);order=key[2]
        if len(group)!=4 or [x['variant'] for x in group] not in ([[0,0,0,0]] if order==0 else [[0,1,1,0]] if order==1 else [[1,0,0,1]]):errors.append('INVALID_BALANCED_GROUP');continue
        if any(x['count']!=x['n'] or x['qpc']>=2**63 for x in group):errors.append('BAD_RESULT_OR_NONMONOTONIC_QPC');continue
        n=group[0]['n'];ticks=[x['qpc'] for x in group];difference=(ticks[0]+ticks[3]-ticks[1]-ticks[2])/(2*n)
        if order==2:difference=-difference
        observations.append(dict(level=key[0],rep=key[1],order=order,n=n,ticks_per_operation_difference=difference,control=order==0))
    per_level=[]
    for level in sorted({r['level'] for r in observations}):
        cohort=[r for r in observations if r['level']==level];controls=[abs(r['ticks_per_operation_difference']) for r in cohort if r['control']];savings=[r['ticks_per_operation_difference'] for r in cohort if not r['control']];n=cohort[0]['n'];noise=max(controls,default=float('inf'));resolution=2/n
        qualified=bool(not errors and len(savings)==6 and min(savings)>noise+resolution)
        hz=clock['hz'] if clock else 0
        per_level.append(dict(level=level,n=n,balanced_pairs=len(savings),maximum_AA_noise_ticks_per_operation=noise,two_tick_resolution_per_operation=resolution,observed_savings_ticks_per_operation=savings,median_savings_ns=statistics.median(savings)*1e9/hz if savings and hz else None,elapsed_model_cycle_equivalent_at_40MHz=statistics.median(savings)*40000000/hz if savings and hz else None,exclusive_CPU_cycles=None,qualified_in_this_boot=qualified,global_Windows_speedup=None))
    phase=guest['result'].get('profile_workload_phase');main_CR3=phase['CR3'] if phase else None
    callers=[x for x in profile['v64']['callers'] if x['caller'] in [0x4200d570,0x4201357d] and x['CR3']==main_CR3]
    probe=[x for group in profile.get('groups',[]) for x in group.get('targets',[]) if x.get('module')=='v65-owned']
    result=dict(trial=trial,scope='Owned private copy of the consumer, not a CRYPT32 DLL integration or a public-export certificate',functional_PASS='V65 LAB PASS' in log,measurement_errors=errors,clock=clock,PIT=pit_summary,PIT_frequency=pit_frequency,rows=len(rows),per_level=per_level,raw_pairs=observations,
        main_process_phase=phase,owned_caller_rows=callers,owned_target_rows=probe,caller_overflow=profile['v64']['caller_overflow'],caller_unreadable=profile['v64']['caller_unreadable'],observed_profile_clock_scope='Entry counts only; raw v64 inclusive-model ticks are not qualified costs',
        actual_CPU=actual,core_binary_drift=core_drift,code_pages_only_owned_fixture=True,normal_and_exception_cases_distinguished=True,clean_shutdown=False,source_payload_SHA256=json.loads((folder/'build.json').read_text())['exe_sha256'],source_results_SHA256=sha(case/'result.json'),system_DLLs_integrated=0,production_promoted=False)
    (folder/'analysis.json').write_text(json.dumps(result,indent=2));print('V65_ANALYSIS',trial,result['functional_PASS'],len(rows),'errors',errors,flush=True)

if __name__=='__main__':analyze(int(sys.argv[1]))
