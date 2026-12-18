"""Retain open prior contracts and distinguish a new test from inherited work."""
import json
from pathlib import Path
from perf_storage_v59 import R,sha
import synth_x86_perf_v61 as e
from portable_arithmetic_proofs_v56 import dependency
OUT=R/'reports/performance-v62'
def main():
    paths=['reports/performance-v61/continuity.json','reports/performance-v61/dynamic-frequency.json','reports/performance-v60/continuation-result.json','reports/performance-v60/performance-comparability.json','reports/performance-v60/flags/result.json','reports/performance-v59/compaction/dispatch-contract/result.json','reports/performance-v59/atomics/context-SSA.json','reports/performance-v59/windows/dx2-4dps-observe-ports-r3/IDE-compiled-bindings.json','reports/performance-v60/FORWARD-ROLL-ES.md']
    rows=[dict(path=p,SHA256=sha(R/p),certificate_transferred=False) for p in paths]
    (OUT/'continuity.json').write_text(json.dumps(dict(evidence=rows,new_dynamic_workload_frequencies=False,DXT_extrapolated=False,RAS_installed=False,CMPXCHG8B_general_handler_removed=False,memory_protections_relaxed_globally=False,new_486_Windows_boot=False,open=['All source entries and code observers for arithmetic integration','Positive writer PID/TID for v19 replacement','Native SFC initialized before a complete prolonged load and clean shutdown/restart cycles','Controlled serial Windows A/A and A/B/A, logging overhead and clock origins','21 four-byte / 2 five-byte XCHG memory and recovery contracts','DIV10 and flag-restoration closure','ATAPI IRQ14/15 delivery and disk-object creation; SP3G CMOS acceptance'],certified_space=0,reused_space=0),indent=2))
    modules=[e,e.s,e.s.m,e.s.d,e.s.prior,e.s.v];sources={str(Path(m.__file__).resolve()):sha(m.__file__) for m in modules};sources.update({str(R/n):sha(R/n) for n in ['search_priority_perf_v62.py','semantic_cache_perf_v62.py','exact_encoding_perf_v62.py']})
    report=dict(source_SHA256=sources,Z3=e.z.get_version_string(),Capstone=dependency('capstone').__version__,PEfile=dependency('pefile').__version__,ISA='386',mode=32,source_model_not_a_binary_certificate=True)
    (OUT/'toolchain.json').write_text(json.dumps(report,indent=2));print('CONTINUITY',len(rows),'source-bound references')
if __name__=='__main__':main()
