"""Kernel-VA full paths, including exact-five-byte inline forms and caller CMP."""
import copy,json,sys
from perf_storage_v59 import R
from portable_arithmetic_proofs_v56 import dependency
import full_helper_pit_perf_v64 as bench
original=bench.forms

def forms():
    rows=original();pe=dependency('pefile').PE(str(R/'reports/performance-v62/active/ntoskrnl.exe'));md=dependency('capstone').Cs(3,4)
    for row in rows[1:6]:
        item=copy.deepcopy(row);suffix=pe.get_data(item['return_RVA'],2);ins=list(md.disasm(suffix,item['return_RVA']));assert len(ins)==1 and ins[0].mnemonic=='cmp'
        item.update(family='native-SIB5-'+hex(item['site_RVA']),native_B='89d0870421',common_suffix=suffix.hex(),A_A=False,no_following_redistribution=True,normal_RAM_IF0_only=True,integration_approved=False)
        rows.append(item)
    return rows

def main():
    bench.OUT=R/'reports/performance-v64/full-native-PIT-r3';bench.OPERAND_VA=0x80087000;bench.RUN_PREFIX='r3';bench.forms=forms
    if sys.argv[1]=='build':
        bench.build();p=bench.OUT/'contract-kernel-VA.json';p.write_text(json.dumps(dict(operand_VA=bench.OPERAND_VA,operand_PA=0x87000,PDE_kernel_user_access=False,full_call_gate_thunk_return_measured=True,native_forms_include_original_following_CMP=True,benchmark_CALL_RET_and_endpoint_cost_common=True,Windows_memory_or_concurrency_certificate=False,production_promoted=False),indent=2))
    else:bench.run(sys.argv[1])
if __name__=='__main__':main()
