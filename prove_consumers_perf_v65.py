"""Sufficient owned-consumer conditions and missing-premise regressions."""
import hashlib,json
from perf_storage_v59 import R,sha
from portable_arithmetic_proofs_v56 import dependency
O=R/'reports/performance-v65/consumers'

def main():
    z=dependency('z3');proofs=O/'proofs';proofs.mkdir(exist_ok=True);rows=[]
    def check(name,pre,difference,expected,scope):
        s=z.Solver();s.set(timeout=5000);s.add(pre);feasible=str(s.check());assert feasible=='sat',(name,feasible);s.add(difference);answer=str(s.check());assert answer==expected,(name,answer);raw=s.to_smt2().encode();h=hashlib.sha256(raw).hexdigest();(proofs/(h+'.smt2')).write_bytes(raw);rows.append(dict(name=name,result=answer,query_SHA256=h,precondition_feasible=feasible,witness=str(s.model()) if answer=='sat' else None,scope=scope))
    B,T,SP,low,high=z.BitVecs('allocated_base valid_context_type caller_SP stack_reservation_low stack_base',32)
    size=z.If(T==2,z.BitVecVal(0x50,32),z.BitVecVal(0x44,32))
    valid=z.And(z.ULE(T,2),(B&3)==0,z.UGE(B,0x10000),z.ULE(B,0x7fff0000))
    check('counter_and_parent_field_inside_real_allocator_size',valid,z.Or(z.ULT(B+12,B),z.UGE(B+15,B+size),z.UGE(B+23,B+size)),'unsat','Tables at CRYPT32 0x16FA0 supply 20,20,32 bytes; allocator adds 0x30. Valid type range remains an explicit caller condition.')
    stack=z.And(valid,z.UGE(low,0x10000),z.ULE(high,0x7fff0000),z.ULT(low,high),z.UGE(SP,low+8),z.ULT(SP,high),z.Or(z.ULE(B+size,low),z.UGE(B,high)))
    index=z.BitVec('shadow_byte_index',32)
    check('owned_block_disjoint_from_all_eight_shadow_bytes',z.And(stack,z.ULT(index,8)),z.And(z.UGE(SP-8+index,B),z.ULT(SP-8+index,B+size)),'unsat','Requires the live allocation to be outside the full reserved stack interval, not merely its current committed limit.')
    fresh,after_borrowed,after_ctor=z.BitVecs('fresh_EDI after_borrowed_call_EDI after_constructor_EDI',32)
    conditions=[after_borrowed==fresh,after_ctor==after_borrowed]
    check('concrete_consumer_argument_composes_if_both_full_EDI_summaries_hold',z.And(*conditions),after_ctor!=fresh,'unsat','Applies only to the specific normal call chain ending at 0x2BE16; lifetime and exceptions are independent.')
    for n in [0,1]:check('missing_EDI_premise_'+str(n),z.And(*[x for j,x in enumerate(conditions) if j!=n]),after_ctor!=fresh,'sat','A dominating allocation does not supply an unproved callee preservation contract.')
    old_object=z.BitVec('borrowed_old_object',32)
    check('fresh_allocation_does_not_protect_intervening_saved_EDI',z.And((fresh&3)==0,z.UGE(fresh,0x10000),old_object+12==SP-16),fresh+1!=fresh,'sat','Architectural stack-alias witness: borrowed D55C RMW can change its saved EDI slot. Reachability under valid API ownership is not asserted.')
    parent=z.BitVec('parent_store_pointer',32)
    check('fresh_child_ownership_does_not_imply_parent_store_nonalias',z.And(stack,parent+12==SP-8),z.And(z.UGE(parent+12,SP-8),z.ULT(parent+12,SP)),'sat','Constructor assigns the separate store pointer to object+0x14. Its ownership must be proved independently of the fresh child.')
    pe=dependency('pefile').PE(str(R/'reports/performance-v64/callers/crypt32.dll'));assert pe.get_data(0x16fa0,12).hex()=='140000001400000020000000'
    result=dict(source_SHA256=sha(R/'reports/performance-v64/callers/crypt32.dll'),analysis_SHA256=sha(__file__),queries=rows,public_export_contract_closed=False,concrete_internal_consumer_closed=False,ownership_not_inferred_from_dominance_alone=True,production_promoted=False)
    (O/'proofs.json').write_text(json.dumps(result,indent=2));print('V65_CONSUMER_PROOFS',len(rows),flush=True)

if __name__=='__main__':main()
