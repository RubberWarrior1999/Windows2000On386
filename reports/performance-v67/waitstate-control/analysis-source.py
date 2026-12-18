"""Predeclared comparison of run15 with the single-setting control."""
import json
import statistics
import sys
from analyze_prefetch_probe_v67 import main as probe
from v67_common import OUT,sha


def main(number):
    case=OUT/'original-boot'/f'run{number:02d}'
    build=json.loads((case/'build.json').read_text())
    receipt_path=build['configuration_receipt'];receipt=json.loads(open(receipt_path).read())
    assert sha(receipt_path)==build['configuration_receipt_SHA256']
    assert receipt['changed_keys']==['Machine.cpu_waitstates'] and receipt['before_default']==0 and receipt['after']==1
    assert not receipt['emulator_binary_modified'] and not receipt['kernel_and_HAL_modified']
    baseline_case=OUT/'original-boot/run15'
    original=json.loads((baseline_case/'build.json').read_text())
    assert original['exe_sha256']==build['exe_sha256']
    assert original['working_reference_disk_SHA256']==build['working_reference_disk_SHA256']
    control=probe(number)
    baseline=json.loads((baseline_case/'prefetch-state-analysis.json').read_text())
    a=json.loads((baseline_case/'clock-calibration-analysis.json').read_text())
    b=json.loads((case/'clock-calibration-analysis.json').read_text())
    baseline_ok=(baseline['status']=='PREFETCH_CLOCK_PROBE_NATIVE_AND_STORAGE_PASS'
                 and [s['interpreter_prefetch_cycles'] for s in baseline['stages']]==[2,2,7,7])
    qualified=(baseline_ok and control['status']=='PREFETCH_CLOCK_PROBE_NATIVE_AND_STORAGE_PASS')
    normalized=qualified and [s['interpreter_prefetch_cycles'] for s in control['stages']]==[2,2,2,2]
    cold_ratios=[]
    if len(a['boots'])==2 and len(b['boots'])==2:
        for n in [262144,1048576,4194304]:
            prior=statistics.median(r['process_CPU_seconds'] for r in a['boots'][0]['rows'] if r['iterations']==n)
            now=statistics.median(r['process_CPU_seconds'] for r in b['boots'][0]['rows'] if r['iterations']==n)
            cold_ratios.append(dict(iterations=n,control_over_baseline_cold_process_CPU=now/prior))
    comparable_cold=(len(cold_ratios)==3 and all(0.95<=r['control_over_baseline_cold_process_CPU']<=1.05 for r in cold_ratios))
    removed=(normalized and comparable_cold and len(b['warm_over_cold'])==3
             and all(0.90<=r['process_CPU_seconds_warm_over_cold']<=1.10
                     and 0.85<=r['QPC_seconds_warm_over_cold']<=1.15
                     and 0.85<=r['GetTickCount_ms_warm_over_cold']<=1.15 for r in b['warm_over_cold']))
    status='WAITSTATE_CONTROL_PARTIAL_OR_INCONCLUSIVE'
    if qualified and normalized:
        status='CONTROLLED_CONFIG_REMOVES_MEASURED_WARM_SLOWDOWN' if removed else 'PREFETCH_NORMALIZED_SLOWDOWN_REMOVAL_NOT_ESTABLISHED'
    result=dict(status=status,baseline_qualified=baseline_ok,control_qualified=qualified,
                prefetch_normalized=normalized,cold_process_CPU_comparison=cold_ratios,
                warm_over_cold=b['warm_over_cold'],baseline_warm_over_cold=a['warm_over_cold'],
                decision_bounds_declared_before_control_launch=dict(cold_CPU=[0.95,1.05],warm_CPU=[0.90,1.10],warm_QPC_and_GTC=[0.85,1.15]),
                unchanged_guest_executable_SHA256=build['exe_sha256'],
                configuration_receipt_SHA256=sha(receipt_path),
                baseline_analysis_SHA256=sha(baseline_case/'prefetch-state-analysis.json'),
                control_analysis_SHA256=sha(case/'prefetch-state-analysis.json'),
                guest_code_optimization_admitted=False,hardware_clock_certified=False,
                exact_emulator_source_build_proven=False,
                scope='Controlled standard memory-timing configuration experiment in the exact5.2 interpreter. No emulator binary, OS binary, global guest timer or protected reference change. No production promotion.')
    (case/'waitstate-control-analysis.json').write_text(json.dumps(result,indent=2));print(status)
    return result


if __name__=='__main__':main(int(sys.argv[1]))
