"""Fork the v63 build recipe, never its files or shared emulator checkout."""
import inspect,json,sys
from perf_storage_v59 import R,sha
import build_observer_perf_v63 as previous
from observer_extension_perf_v64 import patch,extension
OUT=R/'reports/performance-v64/profiler'

def main():
    source=inspect.getsource(previous.main)
    source=source.replace("default=1);a=p.parse_args()","default=2);a=p.parse_args()")
    source=source.replace("if a.revision==2:OUT=OUT.with_name('profiler-r2')","assert a.revision==2")
    needle="src=inspect.getsource(base.main)";assert source.count(needle)==1
    source=source.replace(needle,"combined=patch(combined)\n    "+needle)
    needle="scope=dict(base.__dict__,OUT=OUT,HEADER=combined)";assert source.count(needle)==1
    source=source.replace(needle,"src=src.replace('p43_before(nt4_p32_pc,nt4_p32_cr3,opcode);','p64_before(nt4_p32_pc,nt4_p32_cr3); p43_before(nt4_p32_pc,nt4_p32_cr3,opcode);').replace('p43_after(v43_before_cycles-cycles);','p43_after(v43_before_cycles-cycles); p64_after(v43_before_cycles-cycles);')\n    "+needle)
    namespace=dict(previous.__dict__,OUT=OUT,patch=patch);exec(compile(source,'v64-private-observer-build','exec'),namespace);namespace['main']()
    contract=json.loads((OUT/'contract.json').read_text());contract.update(version=64,context_slots=128,target_row_bytes=2168,passive_read_failure_reasons=True,independent_vector6_total=True,periodic_host_file_IO_disabled=True,NT5_owner_pointer_VA=0xffdff124,thread_generations_closed=False,module_epochs_closed=False,helper_dispatch_debits_are_not_whole_PIT_costs=True,hot_ranges=extension()[1],source_extension_SHA256=sha(R/'observer_extension_perf_v64.py'))
    (OUT/'contract.json').write_text(json.dumps(contract,indent=2));print('V64_OBSERVER_BUILT',contract['exe_SHA256'])
if __name__=='__main__':main()
