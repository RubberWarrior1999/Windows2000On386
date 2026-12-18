"""Three explicitly specialized alternatives; original is always retained."""
import performance_v57 as p

def main():
    sites=p.read(p.V56/'target-proofs.json')['kernel_fold'];first=sites[0];pe=p.d.pefile.PE(first['source'])
    outer=first['rva']-18;raw=pe.get_data(outer,46)
    assert raw[:3]==bytes.fromhex('6633c9') and raw[18:33]==bytes.fromhex(first['original']) and raw[-1]==0xc3
    one=p.asm('xor cx,cx;inc ecx;again:push cx;call inner;pop cx;jc done;loop again;done:ret;inner:')
    assert len(one)==18
    precomputed=raw[:18]+bytes.fromhex(first['alternative'])+raw[33:]
    skip=p.asm('mov eax,0x0fe7a000;xor ecx,ecx;lea edx,[ecx+2];cmp ecx,ecx;ret')
    assert len(skip)==13
    variants=[dict(name='original',raw=raw.hex(),MUL_attempts=65536,diagnostic_coverage='Original repeated reliability test'),
        dict(name='single-MUL',raw=(one+raw[18:]).hex(),MUL_attempts=1,diagnostic_coverage='Retains one MUL and its result checks; loses intermittent failures in later65535 attempts'),
        dict(name='precomputed',raw=precomputed.hex(),MUL_attempts=0,diagnostic_coverage='Retains65536 CALL/RET/loop iterations, replaces the observed multiplication; no MUL fault coverage'),
        dict(name='skip-test',raw=(skip+raw[len(skip):]).hex(),MUL_attempts=0,diagnostic_coverage='Returns the successful architectural outcome without running the test; no MUL fault coverage')]
    # The constant inner path has both JNE conditions false. Check their arithmetic
    # and the fully defined final CMP flags without silently equating MUL undefined flags.
    original_path=bytes.fromhex(first['original'])+p.asm('cmp eax,0x0fe7a000')
    folded_path=bytes.fromhex(first['alternative'])+p.asm('cmp eax,0x0fe7a000')
    normal=p.s.execute(bytes.fromhex(first['original']));branches=p.z.Solver()
    branches.add(p.z.Or(normal['regs']['edx']!=2,normal['regs']['eax']!=0x0fe7a000,p.z.Not(normal['flags']['ZF'])))
    path_proof=p.query(branches,'normal-inner-JNE-not-taken','unsat')
    proof=p.prove(original_path,folded_path,'diagnostic-success-inner');assert proof['proved']
    # Loop termination preserves all flags and ends ECX=0. EAX/EDX are invariant
    # after each successful inner call; caller's other registers are unchanged.
    old_final=original_path+p.asm('mov ecx,0')
    new_final=skip[:-1]
    result=p.prove(old_final,new_final,'skip-success-registers-flags');assert result['proved']
    c=p.z.BitVec('saved_CX',16);counter=p.z.ZeroExt(16,c)-1
    solver=p.z.Solver();solver.add(p.z.Or(p.z.Extract(15,0,counter)!=c-1,
        p.z.And(c!=0,(counter==0)!=(c==1)),p.z.And(c==0,counter!=0xffffffff)))
    recurrence=p.query(solver,'CX-save-restore-LOOP-recurrence','unsat')
    n=p.z.Int('remaining');q=p.z.Solver();q.add(n>=1,n<=65535,p.z.Or(n-1<0,n-1>=n))
    termination=p.query(q,'remaining-loop-ranking','unsat')
    records=[]
    for site in sites:
        image=p.d.pefile.PE(site['source']);start=site['rva']-18;assert image.get_data(start,46)==raw
        records.append(dict(module=site['module'],source=site['source'],source_sha256=site['source_sha256'],outer_rva=start,inner_rva=site['rva'],
            original=raw.hex(),variants=variants,outer_ABI='No arguments; RET32; EAX=0FE7A000h, EDX=2, ECX=0, CF=0 on success; other GPR and nonarithmetic flags preserved.',
            dead_stack_difference='skip-test removes the old writes below its entry ESP made by PUSH CX and the inner CALL; those bytes are outside the returned live stack.',
            same_stack_access_width_single=True,single_CLC_removed='Inner successful return already has CF=0; LOOP preserves flags. No executed NOP or extra access is introduced.',
            accepted_debug_difference='Internal boundaries, number of TF events and diagnostic history differ. Other CPU tests remain byte-for-byte unchanged.',
            normal_inner_proof=proof,branch_path_proof=path_proof,successful_return_proof=result,loop_recurrence=recurrence,termination_ranking=termination,
            profile='Performance Edition: exact-whitelisted86Box52 interpreter only',unknown_hardware_keeps_original=True,production_promoted=False))
    p.dump(p.O/'diagnostic-variants.json',dict(status='BUILT_PENDING_FULL_ROUTINE_TESTS',sites=records,variants=variants,
        formal_scope='Successful ISA model only; not a proof that defective hardware has the same diagnostic outcome. The changed diagnostic contract is explicitly authorized and isolated by profile.',ISO_changes=0))
    print('V57 DIAGNOSTIC VARIANTS BUILT: one MUL, precomputed with loop, skip; successful state proofs UNSAT')

if __name__=='__main__':main()
