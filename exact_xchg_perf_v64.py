"""Exact five-byte native alternatives, with fresh contextual queries."""
import hashlib,json
from perf_storage_v59 import R,sha
from portable_arithmetic_proofs_v56 import dependency
import perf_context_ssa_v59 as engine
OUT=R/'reports/performance-v64'

def main():
    image=R/'reports/performance-v62/active/ntoskrnl.exe';assert sha(image)=='edab541dd609761620ae407d0275887203c9ea0a12f02e410ea77e6799dfa48e'
    pe=dependency('pefile').PE(str(image));c=dependency('capstone');md=c.Cs(c.CS_ARCH_X86,c.CS_MODE_32);md.detail=True
    prior=json.loads((R/'reports/performance-v59/atomics/context-SSA.json').read_text());rank=json.loads((R/'reports/performance-v63/profile-workload/priorities.json').read_text())['ranked_XCHG_contexts']
    sites={x['site_RVA']:x['observed_helper_entries'] for x in rank};rows=[]
    for site,freq in sorted(sites.items(),key=lambda x:-x[1]):
        original=pe.get_data(site,5);candidate=bytes.fromhex('89d0870421');ins=list(md.disasm(original,site));new=list(md.disasm(candidate,site))
        assert len(ins)==2 and ins[0].mnemonic=='cmpxchg' and ins[1].mnemonic=='jne' and len(new)==2 and new[1].mnemonic=='xchg' and new[1].op_str=='dword ptr [ecx], eax'
        context=engine.analyze(pe.get_data,site+5,4)
        queries=[]
        for q in context['queries']:
            data=q['SMT2'].encode();assert hashlib.sha256(data).hexdigest()==q['SHA256'];folder=OUT/'proofs';folder.mkdir(exist_ok=True);(folder/(q['SHA256']+'.smt2')).write_bytes(data)
            queries.append({k:v for k,v in q.items() if k!='SMT2'})
        context=dict(context,queries=queries)
        rows.append(dict(site_RVA=site,frequency_v63=freq,old=original.hex(),new=candidate.hex(),old_bytes=5,new_bytes=5,assembly=[i.mnemonic+' '+i.op_str for i in new],following_context=context,
            all_GPR_and_arithmetic_flags_after_context=context['all_explored_paths_converged'],precondition='The CAS retry loop and native XCHG are the same successful abstract atomic exchange over ordinary RAM; no observer depends on failed CAS memory transactions.',
            no_EDX_clobber=True,no_NOP=True,no_following_redistribution=True,additional_bytes_certified=0,source_entries_closed=False,memory_permissions_COW_faults_closed=False,concurrency_and_external_observers_closed=False,integration_approved=False))
    output=dict(rows=rows,source_SHA256=sha(image),source_context_engine_SHA256=sha(engine.__file__),conditional_convergence=sum(x['all_GPR_and_arithmetic_flags_after_context'] for x in rows),sites=len(rows),prior_five_byte_register_XCHG_variants_preserved=True,old_variant_counts_are_not_independent_savings=True,production_promoted=False)
    path=OUT/'exact-XCHG.json';assert not path.exists();path.write_text(json.dumps(output,indent=2));print('EXACT_SIB_XCHG',len(rows),output['conditional_convergence'])

if __name__=='__main__':main()
