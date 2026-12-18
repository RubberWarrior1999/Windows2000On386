"""Lower proved SSA affine forms directly to natural ModR/M and SIB EAs."""
import json
import superopt_ssa_v55 as s
O=s.O
def main():
    report=json.loads((O/'DP-catalog.json').read_text());rows=[]
    for row in report['windows']:
        old=bytes.fromhex(row['original']);ins=s.m.instructions(old);prefix=b''
        for i in ins[:-1]:
            if i.mnemonic=='mov' and i.operands[1].type==s.d.X86_OP_IMM:prefix+=bytes(i.bytes)
            else:break
        suffix=bytes(ins[-1].bytes);goal=s.execute(old);initial=s.execute(prefix)
        changed=[r for r in s.R if not s.z.is_true(s.z.simplify(goal['regs'][r]==initial['regs'][r]))]
        additions=[]
        if len(changed)==1:
            dst=s.R.index(changed[0])
            for relation in row.get('reconstructed_affine_relations',[]):
                if relation.get('primitive_width') or 'source' not in relation:continue
                coefficient=relation['coefficient'];src=s.R.index(relation['source']);offset=relation['offset'];width=relation['width'];codes=[]
                if coefficient==1:codes+=s.prior.enc_lea(dst,src,None,1,offset&0xffffffff,width)
                if coefficient in [2,3,5,9] and src!=4:codes+=s.prior.enc_lea(dst,src,src,coefficient-1,offset&0xffffffff,width)
                for code in codes:
                    new=prefix+code+suffix;proof=s.verify(old,new,save=O/'proofs'/('direct-affine-'+s.d.sha(old+new)[:24]+'.smt2'))
                    if proof['proved']:additions.append(dict(new=new.hex(),asm=[i.mnemonic+' '+i.op_str for i in s.m.instructions(new)],
                        bytes=len(new),instructions=len(s.m.instructions(new)),theoretical_bytes_saved=len(old)-len(new),
                        construction='PROVED_SSA_AFFINE_TO_MODRM_SIB',proof=proof))
        rows.append(dict(row,alternatives=list({a['new']:a for a in row['alternatives']+additions}.values())))
    beam=json.loads((O/'catalog.json').read_text())
    for row in beam['windows']:
        target=next((r for r in rows if r['name']==row['name']),None)
        if target:target['alternatives']=list({a['new']:a for a in target['alternatives']+row['alternatives']}.values())
    s.v.dump(O/'merged-catalog.json',dict(status='COMPLETE_BOUNDED_GENERATED_ALTERNATIVES',windows=rows,
        budgets=s.BUDGET,production_approved=0,actual_bytes_recovered=0,ISO_changes=0))
    print('MERGED SSA',len(rows),sum(len(r['alternatives']) for r in rows),flush=True)
if __name__=='__main__':main()
