"""Record limits that are part of the timing and attribution contract."""
import json
from perf_storage_v59 import R,sha

def main():
    p=R/'reports/performance-v63'
    data=dict(original_window_RVA='0x36371',original_context_RVA='0x3636e',original_eight_bytes='83e603f7de83e603',alternative_eight_bytes='f7de81e603000000',context_bytes=18,unroll=16,entry_offset=256,loop_offset=32,fragment_first_offset=291,original_fragment_mod16=1,benchmark_fragment_mod16=[(291+18*j)%16 for j in range(16)],alignment_mixture=True,exact_original_virtual_address_performance_certified=False,common_call_setup_and_return_included=True,CPU_cycles_exclusive=False,GetThreadTimes_quantized=True,thread_residence_states_inferred=False,priority_changes_not_global_kernel_changes=True,trial4_has_unused_PIT_fixture_files_before_measurement=True,RTC_controlled_for_determinism_test=False,production_promoted=False)
    dest=p/'ring3/measurement-context.json'
    if dest.exists():assert json.loads(dest.read_text())==data
    else:dest.write_text(json.dumps(data,indent=2))
    src=R.parent/'86box-eisa-master-local/source/src/config.c';s=src.read_text(encoding='utf-8');start=s.index('p = ini_section_get_string(cat, "time_sync", NULL);')
    dest=p/'RTC-source-binding.json';assert not dest.exists();dest.write_text(json.dumps(dict(source=str(src),SHA256=sha(src),witness=s[start:start+580],scope='Exact profiler source default; the four baseline-binary boots did not explicitly freeze RTC. No deterministic instruction-path claim.'),indent=2))
if __name__=='__main__':main()
