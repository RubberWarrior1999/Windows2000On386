"""Semantic arithmetic terminals expose same-boundary flag counterexamples."""
import json
import lea_sequences_v53 as s
z=s.z;O=s.O/'arithmetic'
def candidates(state,target,dst,width):
    pool=set(s.grammar(target,state,dst,width));reg=(s.R if width==32 else s.lm.R16)[dst]
    codes=[]
    for src in range(8):
        for op in ['add','sub','and','or','xor']:
            codes.append(s.v.d.asm(op+' '+reg+','+(s.R if width==32 else s.lm.R16)[src],0))
    for count in [1,2,3,4]:codes.append(s.v.d.asm('shl '+reg+','+str(count),0))
    for code in codes:
        out=s.execute(code)['regs'][s.R[dst]]
        out=z.substitute(out,*[(z.BitVec(r,32),state[r]) for r in s.R])
        if width==16:out=z.Extract(15,0,out)
        solver=z.Solver();solver.set(timeout=100);solver.add(out!=target)
        if solver.check()==z.unsat:pool.add(code)
    return pool
def main():
    O.mkdir(exist_ok=True);(O/'proofs').mkdir(exist_ok=True);rows=[]
    original=json.loads((s.O/'synthesis.json').read_text())
    for family in original['families']:
        old=bytes.fromhex(family['old']);prefix=b'';alts={}
        for i in s.m.instructions(old):
            if i.mnemonic in ['cmp','test']:prefix+=bytes(i.bytes);continue
            if i.operands[0].type!=s.v.d.X86_OP_REG:break
            state=s.execute(prefix)['regs'];out=s.execute(prefix+bytes(i.bytes))['regs']
            dst=s.R.index(s.m.FAMILIES[i.reg_name(i.operands[0].reg)][0]);width=i.operands[0].size*8
            target=out[s.R[dst]];target=target if width==32 else z.Extract(15,0,target)
            for code in candidates(state,target,dst,width):
                if code==bytes(i.bytes) or len(code)!=i.size:continue
                new=prefix+code+old[len(prefix)+i.size:];proof=s.compare(old,new)
                if proof['endpoint_proved']:
                    proof=s.compare(old,new,O/'proofs'/(family['family'].replace('/','-')+'-%s.smt2'%new.hex()))
                    alts[new.hex()]=dict(new=new.hex(),asm=[j.mnemonic+' '+j.op_str for j in s.m.instructions(new)],
                        changed_instruction=i.address,same_instruction_sizes=True,**proof)
            prefix+=bytes(i.bytes)
        rows.append(dict(family=family['family'],old=old.hex(),alternatives=list(alts.values())))
        print('ARITHMETIC TERMINALS',family['family'],len(alts),flush=True)
        s.v.dump(O/'progress.json',dict(completed=len(rows),total=len(original['families']),families=rows))
    s.v.dump(O/'synthesis.json',dict(status='COMPLETE_ADDITIONAL_ARITHMETIC_GRAMMAR',families=rows,
        grammar='Semantic ADD/SUB/AND/OR/XOR register terminals and SHL1..4 plus EA/MOV/IMUL grammar, at every original boundary. Candidate equalities are proved for the unchanged symbolic prefix.',
        strict_rule='Equal count, size and PC alone do not waive intermediate EFLAGS/undefined provenance differences.',
        production_approved=0,actual_bytes_recovered=0,ISO_changes=0))
if __name__=='__main__':main()
