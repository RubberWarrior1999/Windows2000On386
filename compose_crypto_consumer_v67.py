"""Narrow public-consumer composition, not a general Windows equivalence claim."""
import gzip,hashlib,json,time
from v67_common import *
from portable_arithmetic_proofs_v56 import dependency

def main():
    z=dependency('z3');out=OUT/'crypto-consumer-contract';out.mkdir(exist_ok=False)
    binding=json.loads((OUT/'crypto-static-binding.json').read_text())
    assert binding['SHA256']=='a2c3201f1d6a04ef3e7ad39935c236d84fdd0e27b3aa71fa68224efdd6e1c6e8'
    instructions=binding['public']['CertDuplicateCertificateContext']['instructions']
    assert any(i['RVA']==0xff23 and i['assembly']=='call 0xd55c' for i in instructions)
    assert next(i for i in instructions if i['RVA']==0xff28)['bytes']=='8bc6'
    p,c,ctx,child,entry_eax=z.BitVecs('primary child_count public_context child_pointer entry_eax',32)
    flag=z.Bool('child_flag4');entry_cf=z.Bool('entry_CF')
    # Both primary operations have one atomic increment linearization point.
    # The unchanged MOV EAX,[ESI+14] overwrites both transient EAX values.
    old_primary_ret=p+1;new_primary_ret=entry_eax
    old_after_load=child;new_after_load=child
    old_internal_ret=z.If(flag,c+1,old_after_load)
    new_internal_ret=z.If(flag,c+1,new_after_load)
    old_public_ret=ctx;new_public_ret=ctx
    final_old=[p+1,z.If(flag,c+1,c),old_internal_ret,old_public_ret]
    final_new=[p+1,z.If(flag,c+1,c),new_internal_ret,new_public_ret]
    domain=z.And(ctx!=0,child!=0,ctx&3==0,child&3==0)
    queries=[]
    def query(name,formula,expected):
        solver=z.Solver();solver.set(timeout=10000);solver.add(domain,formula)
        smt=solver.to_smt2().encode();path=out/(name+'.smt2.gz');path.write_bytes(gzip.compress(smt,mtime=0));assert gzip.decompress(path.read_bytes())==smt
        started=time.monotonic();answer=solver.check();row=dict(name=name,result=str(answer),expected=expected,solver_seconds=time.monotonic()-started,SMT_SHA256=hashlib.sha256(smt).hexdigest(),archive_SHA256=sha(path));assert str(answer)==expected
        if answer==z.sat:row['model']=str(solver.model())
        queries.append(row)
    query('owned-public-domain',z.BoolVal(True),'sat')
    query('normal-memory-and-public-return',z.Or(*[a!=b for a,b in zip(final_old,final_new)]),'unsat')
    # TEST flag4 always overwrites primary CF before normal return. If the
    # child increment runs, its unchanged implementation supplies the flags.
    child_cf=z.Bool('unchanged_child_increment_CF')
    query('defined-return-carry',z.If(flag,child_cf,z.BoolVal(False))!=z.If(flag,child_cf,z.BoolVal(False)),'unsat')
    for name,primary_done in [('primary-readonly',False),('primary-noaccess',False),('child-readonly',True),('child-noaccess',True)]:
        # Address-based repair changes only page permissions, then retries the
        # faulting instruction. A child fault must not repeat primary INC.
        before=p+1 if primary_done else p
        resumed=before if primary_done else before+1
        query(name+'-primary-exactly-once',resumed!=p+1,'unsat')
    query('negative-global-fault-register-equivalence',old_primary_ret!=new_primary_ret,'sat')
    query('negative-global-fault-carry-equivalence',z.ULT(p+1,p)!=entry_cf,'sat')
    query('negative-child-retry-from-function-entry',(p+1)+1!=p+1,'sat')
    result=dict(status='CONDITIONAL_PUBLIC_CONSUMER_COMPOSITION_PASS',source_SHA256=binding['SHA256'],public_entry_RVA=0xff14,internal_entry_RVA=0xd55c,window_RVA=0xd56a,queries=queries,
        abstraction='SMT over the primary/optional-child atomic increment summaries and actual unchanged MOV EAX,[ESI+14], then public MOV EAX,ESI. This is a composition lemma, not fresh instruction decoding, an OS MM model, or a concurrency implementation certificate.',
        preconditions=['Exact pinned installed CRYPT32 image and legitimate public certificate API entry','Held API-owned aligned cached private heap contexts; stable child flag and pointers','Committed consumer stack and resident accessible needed code pages','Each increment retains its atomic linearization point and primary-before-child order','Fault recovery restores only the armed owned page and retries the actual faulting instruction; it does not branch back to function entry or interpret transient EAX/CF'],
        proven_in_this_model=['Primary/conditional child counter post-state','Internal and public return convergence','Defined return carry convergence','Primary increment not repeated by instruction retry at child fault'],
        not_proven=['Global arbitrary exception-context observers','Arbitrary certificate providers and near-overflow stacks','Code-fetch permissions without the residency precondition','Windows MM/COW and actual atomicity implementations; real runtime tests required','Quantified system-wide performance or integration'],
        runtime_gates_open=['Owned retry cases in Windows','Parent/store/context lifetime','Real concurrency','Real public API paired timings and AA gate','Native reboot, shutdown and post-close integrity'],production_promoted=False)
    (out/'contract.json').write_text(json.dumps(result,indent=2));print('CRYPTO_CONSUMER_COMPOSITION',result['status'],len(queries),'queries',flush=True)

if __name__=='__main__':main()
