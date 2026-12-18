"""Removed CALL/PUSH writes cannot be ignored without a stack-alias contract."""
import json
from perf_storage_v59 import R
from portable_arithmetic_proofs_v56 import dependency
from prove_hot_perf_v64 import prove

def main():
    z=dependency('z3');sp,m,datum,ret=z.BitVecs('caller_SP initial_counter initial_data return_address',32);one=z.BitVecVal(1,32)
    rows=[]
    rows.append(prove('CRYPT_counter_aliases_removed_argument_push',[sp==0x120004,m==0,(sp-4)+one!=m+one],'sat','If the counter aliases the argument PUSH slot, eliminating that write changes its initial value. Heap/object ownership must exclude this alias.'))
    rows.append(prove('CRYPT_data_read_aliases_removed_return_shadow',[datum!=ret,datum+12!=ret+12],'sat','If [ESI+14] aliases the CALL return shadow, the later TEST effective address need not agree. The common-read proof requires an independent nonalias/liveness obligation.'))
    target=R/'reports/performance-v64/CRYPT32-stack-alias-regressions.json';assert not target.exists();target.write_text(json.dumps(dict(proofs=rows,ordinary_RAM_alone_not_sufficient=True,stack_alias_contract_closed=False,integration_approved=False,production_promoted=False),indent=2));print('STACK_ALIAS_REGRESSIONS',len(rows))
if __name__=='__main__':main()
