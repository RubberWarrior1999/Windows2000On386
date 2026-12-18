"""Source-bound byte-memory model of the real CRYPT32 window and removed shadows.

This models a successfully linearized atomic operation, not a scheduler or MMU.
Separate fault and concurrency obligations are intentionally not discharged here.
"""
import hashlib,json
from perf_storage_v59 import R,sha
from portable_arithmetic_proofs_v56 import dependency

OUT=R/'reports/performance-v64/crypt-contracts'

def main():
    z=dependency('z3');pefile=dependency('pefile')
    source=R/'reports/performance-v64/callers/crypt32.dll';kernel=R/'reports/performance-v64/callers/kernel32.dll'
    pe=pefile.PE(str(source));kp=pefile.PE(str(kernel))
    assert pe.get_data(0xd56a,13).hex()=='8d460c50ffd78b4614f6400c04'
    assert kp.get_data(0xb5c0,17).hex()=='8b4c2404b801000000900fc10140c20400'
    M=z.Array('initial_byte_memory',z.BitVecSort(32),z.BitVecSort(8))
    O,S,E=z.BitVecs('object_ESI window_ESP initial_EAX',32)
    addr=O+12;one=z.BitVecVal(1,32)
    def load(m,a,n=4):return z.Concat(*[z.Select(m,a+k) for k in reversed(range(n))]) if n>1 else z.Select(m,a)
    def store(m,a,v):
        for k in range(4):m=z.Store(m,a+k,z.Extract(8*k+7,8*k,v))
        return m
    def shadow(a):return z.Or(*[a==S-k for k in range(1,9)])
    def separated(a,n):return z.And(*[z.Not(shadow(a+k)) for k in range(n)])
    # Stack at the window is below saved EDI/ESI. CALL's actual return VA is fixed.
    pushed=store(store(M,S-4,addr),S-8,z.BitVecVal(pe.OPTIONAL_HEADER.ImageBase+0xd570,32))
    old_count=load(pushed,addr);new_count=load(M,addr)
    old_mem=store(pushed,addr,old_count+one);new_mem=store(M,addr,new_count+one)
    old_datum=load(old_mem,O+20);new_datum=load(new_mem,O+20)
    old_test=load(old_mem,old_datum+12,1);new_test=load(new_mem,new_datum+12,1)
    aligned=z.And((S&3)==0,(O&3)==0)
    counter_safe=separated(addr,4);field_safe=separated(O+20,4);test_safe=separated(old_datum+12,1)
    pre=z.And(aligned,counter_safe,field_safe,test_safe)
    rows=[];proofdir=OUT/'proofs';proofdir.mkdir(parents=True,exist_ok=True)
    def check(name,conditions,difference,expected):
        s=z.Solver();s.set(timeout=15000);s.add(conditions)
        feasible=str(s.check());assert feasible=='sat',(name,'unproven preconditions',feasible)
        s.add(difference);answer=str(s.check());assert answer==expected,(name,answer)
        raw=s.to_smt2().encode();h=hashlib.sha256(raw).hexdigest();(proofdir/(h+'.smt2')).write_bytes(raw)
        rows.append(dict(name=name,preconditions_feasible=feasible,result=answer,query_SHA256=h,witness=str(s.model()) if answer=='sat' else None))
    check('same_value_at_atomic_linearization',z.And(aligned,counter_safe),old_count!=new_count,'unsat')
    check('same_first_following_read_and_EAX',pre,old_datum!=new_datum,'unsat')
    check('same_second_read_EA_and_byte',pre,z.Or(old_datum+12!=new_datum+12,old_test!=new_test),'unsat')
    arbitrary=z.BitVec('arbitrary_observed_byte_address',32)
    check('same_all_memory_outside_retired_stack_shadows',z.And(pre,z.Not(shadow(arbitrary))),z.Select(old_mem,arbitrary)!=z.Select(new_mem,arbitrary),'unsat')
    # All other GPRs are either unchanged, the common argument ECX, or balanced ESP.
    old_regs=dict(eax=old_datum,ecx=load(pushed,S-4),esp=S,esi=O)
    new_regs=dict(eax=new_datum,ecx=addr,esp=S,esi=O)
    for r in ['ebx','edx','ebp','edi']:old_regs[r]=new_regs[r]=z.BitVec('preserved_'+r,32)
    def test_flags(byte):
        v=byte&4
        return dict(CF=z.BoolVal(False),OF=z.BoolVal(False),ZF=v==0,SF=z.Extract(7,7,v)==1,PF=z.Extract(2,2,byte)==0)
    fa,fb=test_flags(old_test),test_flags(new_test)
    check('eight_registers_and_five_defined_TEST_flags',pre,z.Or(*[old_regs[r]!=new_regs[r] for r in old_regs],*[fa[f]!=fb[f] for f in fa]),'unsat')
    # Permanent, executable memory counterexamples; do not substitute numeric tautologies.
    check('counter_alias_of_removed_PUSH_is_functional',z.And(aligned,addr==S-4),old_count+one!=new_count+one,'sat')
    check('following_field_alias_of_removed_CALL_changes_EA',z.And(aligned,counter_safe,O+20==S-8),old_datum+12!=new_datum+12,'sat')
    check('following_TEST_aliases_retired_shadow',z.And(aligned,counter_safe,field_safe,old_datum+12==S-8),old_test&4!=new_test&4,'sat')
    record=dict(source_SHA256=sha(source),API_source_SHA256=sha(kernel),source_model_SHA256=sha(__file__),old='8d460c50ffd7',new='8d4e0cf0ff01',RVA=0xd56a,
        queries=rows,byte_memory_with_partial_aliases_and_32bit_wrap=True,AF_after_TEST='undefined; not compared',
        proven_only_under=['same successfully linearized 32-bit RMW and initial memory','aligned object and stack','counter, following field and TEST byte disjoint from the eight retired shadow bytes','retired shadow bytes not otherwise observed'],
        remaining=['static ownership of every reachable object','possible concurrent observers of retired shadows or code','all indirect entries and custom exception consumers','MMU/COW/permission and fault repair experiments','Ring3 performance and Windows A/B'],
        actual_concurrent_execution_model=False,MMU_or_fault_proof=False,integration_approved=False,production_promoted=False)
    (OUT/'byte-model.json').write_text(json.dumps(record,indent=2));print('BYTE_CONTRACT',len(rows),'queries; conditional only',flush=True)

if __name__=='__main__':main()
