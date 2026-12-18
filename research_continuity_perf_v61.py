"""Bind carried obligations and qualified counters without copying certificates."""
import json
from perf_storage_v59 import R,sha
OUT=R/'reports/performance-v61'
def main():
    paths=['reports/performance-v60/continuation-result.json','reports/performance-v60/probe-thread-structure.json','reports/performance-v60/performance-comparability.json','reports/performance-v60/owned-perf-v60-native-aligned.json','reports/performance-v60/owned-perf-v60-ntdll-trace.json','reports/performance-v60/flags/result.json','reports/performance-v59/compaction/dispatch-contract/result.json','reports/performance-v59/atomics/context-SSA.json','reports/performance-v59/windows/dx2-4dps-observe-ports-r3/IDE-compiled-bindings.json']
    rows=[dict(path=p,SHA256=sha(R/p)) for p in paths];freq=R/'reports/atomic-contracts-v61/DXTMSFT/windows-frequency';counters=[]
    for p in freq.glob('guest-log*.json'):
        r=json.loads(p.read_text());counters.append(dict(path=str(p),SHA256=sha(p),completed=r.get('completed'),frequency_qualified=r.get('frequency_qualified'),usable_as_representative_frequency=False))
    report=dict(status='CARRIED_CONTRACTS_AND_SOURCE_EVIDENCE',evidence=rows,dynamic_counter_evidence=counters,frequency_qualified=False,CPU_hotness_invented=False,priorities=['Resolve native SFC initialization and observed unfinished load before Windows A/B','Trace positive file replacement operation; preserve pinned v19 evidence','Close IDE IRQ delivery/PnP and SP3G BIOS input rather than changing VGA','Certify memory/fault and entries for 21 four-byte and 2 five-byte XCHG candidates','Retain flag-restoration and DIV10 counterexamples and reference closure gates'],space=dict(potential=24,certified=0,assigned=0,reused=0),new_windows_execution=False,certificates_transferred=False)
    (OUT/'continuity.json').write_text(json.dumps(report,indent=2));print('CARRIED',len(rows),'source-bound obligations;',len(counters),'counter logs; unqualified logs not converted into frequency')
if __name__=='__main__':main()
