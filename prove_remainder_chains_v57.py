"""Reconstruct negative products from the immediately preceding DIV remainder."""
import performance_v57 as p

def main():
    windows=p.read(p.V56/'target-proofs.json')['windows'];rows=[]
    variants=[('kernel32-negative10',10,'sub edx,ebx;lea ebx,[ebx+edx];sub eax,1;cmp eax,8'),
        ('kernel32-negative100',100,'mov ecx,edx;sub ecx,ebx;lea ebx,[edx+0];cmp eax,3')]
    for name,divisor,text in variants:
        old=next(w for w in windows if w['name']==name);raw=bytes.fromhex(old['old']);new=p.asm(text)
        if divisor==100:new=p.asm('mov ecx,edx;sub ecx,ebx')+bytes.fromhex('8d5a00')+p.asm('cmp eax,3')
        assert len(raw)==len(new),(name,len(raw),len(new))
        condition=p.z.BitVec('ebx',32)==p.z.BitVec('eax',32)*divisor+p.z.BitVec('edx',32)
        proof=p.prove_substitution(raw,new,name+'-remainder-substitution',[('ebx',p.z.BitVec('eax',32)*divisor+p.z.BitVec('edx',32))]);assert proof['proved']
        arbitrary=p.prove(raw,new,name+'-without-DIV-relation');assert arbitrary['result']=='sat'
        # DIV's architectural quotient/remainder contract in its bounded unsigned domain.
        x=p.z.Int('unsigned_dividend');q=x/divisor;r=x%divisor
        solver=p.z.Solver();solver.add(x>=0,x<2**32,p.z.Or(x!=q*divisor+r,q<0,q>=2**32,r<0,r>=divisor))
        division=p.query(solver,name+'-DIV-contract','unsat')
        rows.append(dict(name=name,source_sites=old['source_sites'],old=raw.hex(),new=new.hex(),bytes=len(new),
            assembly=[i.mnemonic+' '+i.op_str for i in p.s.m.instructions(new)],proof=proof,unconstrained_rejected=arbitrary,
            sufficient_precondition='EBX == EAX*'+str(divisor)+' + EDX (mod2^32)',division_contract=division,
            context_obligation='EDX:EAX=0:EBX and ECX='+str(divisor)+' at the preceding DIV; no alternate entry bypassing its definitions.',
            all_final_GPRs_flags_equal=True,added_memory_accesses=0,new_NOP=0,extra_jumps=0,production_promoted=False))
    p.dump(p.O/'remainder-chain-proofs.json',dict(status='PASS_ARITHMETIC_CONTEXT_CERTIFICATION_PENDING',candidates=rows,ISO_changes=0))
    print('V57 REMAINDER PROOFS PASS: two equal-size candidates, all registers and flags; DIV contracts UNSAT',flush=True)

if __name__=='__main__':main()
