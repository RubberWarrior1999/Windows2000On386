"""Exact LEA32 preconditions, encoding generation, and nonvacuous path proofs.

Synthetic contexts exercise the prover; they are never evidence for a real site.
All production candidates must separately pass rooted code and all-entry checks.
"""
import json,struct
import lea16_address_v50 as base
import prefix_semantic_catalog_v48 as sem
import boolean_algebra_v43 as q
d=base.d;z=q.z;O=d.R/'reports/lea32-address-v51'

def solve(name,condition,bad):
    s=z.Solver();s.add(condition);assert s.check()==z.sat,'Vacuous path '+name
    s.add(bad);result=s.check();path=O/'proofs'/(name+'.smt2');path.write_text(s.to_smt2())
    return dict(name=name,result=str(result),counterexample=str(s.model()) if result==z.sat else None,
        feasible_precondition=True,query=str(path),sha256=d.sha(path.read_bytes()))

def templates():
    regs=[z.BitVec(r,32) for r in base.REG32];proofs=[];rows=[]
    for dst in range(8):
        for mod in range(3):
            for rm in range(8):
                absolute=mod==0 and rm==6;ids=() if absolute else base.MATRIX[rm]
                width=16 if absolute or mod==2 else 8 if mod==1 else 0
                disp=z.BitVec('disp%d'%width,width) if width else None
                old=z.ZeroExt(16,base.expression(regs,ids,disp,16))
                native=z.ZeroExt(16,disp) if absolute else base.expression(regs,ids,disp,32)
                # Equality has exactly one weakest predicate over these inputs:
                # high 16 bits of the *complete modular sum* must be zero.
                predicate=z.ULE(native,q.BV(65535,32))
                equivalence=(old==native)==predicate
                p=solve('exact-d%d-m%d-r%d'%(dst,mod,rm),z.BoolVal(True),z.Not(equivalence));assert p['result']=='unsat'
                p.update(destination=base.REG32[dst],displacement_bits=width,
                    exact_necessary_and_sufficient_condition=str(z.simplify(predicate)),
                    full_GPRs_and_EFLAGS='Only destination is written; other GPRs and all flags retained identically.')
                proofs.append(p)
                values=[0] if not width else [-128,-1,0,1,127] if width==8 else [-32768,-129,-1,0,1,127,128,32767]
                for value in values:
                    tail=b'' if not width else bytes([value&255]) if width==8 else struct.pack('<H',value&65535)
                    oldraw=b'\x67\x8d'+bytes([(mod<<6)|(dst<<3)|rm])+tail
                    accepted=[]
                    for raw in base.native32(dst,ids,value,len(oldraw),prefix=b''):
                        ni=next(d.MD.disasm(raw,0));oldvalue=z.ZeroExt(16,base.expression(regs,ids,q.BV(value,16) if width else None,16))
                        newvalue=base.mapped_ea(ni,regs);condition=z.ULE(newvalue,q.BV(65535,32))
                        s=z.Solver();s.add(condition,oldvalue!=newvalue);assert s.check()==z.unsat
                        accepted.append(dict(bytes=raw.hex(),asm=ni.mnemonic+' '+ni.op_str,
                            exact_precondition=str(z.simplify(condition)),conditional_only=True))
                    rows.append(dict(old=oldraw.hex(),old_asm=next(d.MD.disasm(oldraw,0)).op_str,
                        alternatives=accepted,source_shape=[dst,mod,rm],production_approved=False))
    return dict(status='EXACT_CONDITIONAL_TEMPLATE_PROOFS',proofs=proofs,encodings=rows,
        shapes=len(proofs),concrete_encodings=len(rows),same_size_cases=sum(bool(x['alternatives']) for x in rows),
        mathematical_condition='EA32 == ZeroExtend16(EA16) iff Extract(31,16,EA32)==0, for congruent low-16 mappings.',
        high_source_bits_zero_not_necessary=True,high_source_bits_zero_not_sufficient_for_sums=True,
        wrapping_at_32_bits_allowed=True,individual_source_ranges_not_required_when_correlations_prove_the_sum=True)

def contexts():
    model=sem.semantics();rows=[]
    # These fixtures are explicitly not extracted from production binaries.
    fixtures=[
      ('movzx-word-sum-overflow','movzx ebx,bx;movzx esi,si',0,None,False),
      ('movzx-byte-bounded','movzx ebx,bl;movzx esi,dl',0,None,True),
      ('and-ffff-insufficient','and ebx,65535;and esi,65535',0,None,False),
      ('known-bits-7fff','and ebx,32767;and esi,32767',0,None,True),
      ('zero-plus-word','xor ebx,ebx;movzx esi,si',0,None,True),
      ('constant-high-cancellation','mov ebx,65536;mov esi,0xffff0001',0,None,True),
      ('shr16-insufficient','shr ebx,16;shr esi,16',0,None,False),
      ('shr17-bounded','shr ebx,17;shr esi,17',0,None,True),
      ('movsx-negative','movsx ebx,bx;xor esi,esi',0,None,False),
      ('movsx-with-positive-branch','movsx ebx,bx;xor esi,esi',0,'signed-positive',True),
      ('partial16-unknown-upper','mov bx,1;xor esi,esi',0,None,False),
      ('partial16-established-upper','xor ebx,ebx;mov bx,0xffff;xor esi,esi',0,None,True),
      ('partial8-retains-known-range','movzx ebx,bx;mov bh,0xff;xor esi,esi',0,None,True),
      ('positive-disp-masked-only','movzx ebx,bx;xor esi,esi',127,None,False),
      ('positive-disp-unsigned-branch','movzx ebx,bx;xor esi,esi',127,'upper-ff80',True),
      ('negative-disp-no-lower-bound','movzx ebx,bx;xor esi,esi',-128,None,False),
      ('negative-disp-lower-branch','movzx ebx,bx;xor esi,esi',-128,'lower-80',True),
      ('correlated-subtraction','movzx ebx,bx;mov esi,65535;sub esi,ebx',0,None,True),
      ('signed-comparison-not-unsigned','xor esi,esi',0,'signed-less-65536',False),
    ]
    for name,code,disp,branch,expected in fixtures:
        raw=d.asm(code,0);regs,flags,undefined=model(raw)
        cond=z.BoolVal(True)
        if branch=='signed-positive':cond=regs['ebx']>=0
        if branch=='upper-ff80':cond=z.ULE(regs['ebx'],q.BV(0xff80,32))
        if branch=='lower-80':cond=z.UGE(regs['ebx'],q.BV(128,32))
        if branch=='signed-less-65536':cond=regs['ebx']<65536
        native=regs['ebx']+regs['esi']+q.BV(disp,32);old=z.ZeroExt(16,z.Extract(15,0,native))
        row=solve('context-'+name,cond,old!=native);assert (row['result']=='unsat')==expected
        row.update(predecessor=code,bytes=raw.hex(),branch_constraint=branch,displacement=disp,
            classification='SYNTHETIC_PROVER_REGRESSION_NOT_PRODUCTION_EVIDENCE',all_registers_preserved_except_LEA_destination=True)
        rows.append(row)
    # A merge is accepted only if every feasible incoming path proves equality.
    for name,paths in [('diamond-all-safe',['known-bits-7fff','zero-plus-word']),
                       ('diamond-one-unsafe',['known-bits-7fff','partial16-unknown-upper'])]:
        selected=[r for r in rows if r['name'].removeprefix('context-') in paths]
        rows.append(dict(name=name,paths=paths,all_feasible_paths_required=True,
            accepted=all(r['result']=='unsat' for r in selected),dominance='Fixture entry dominates both branches; each branch dominates its incoming merge edge.',
            real_binary_CFG=False))
    return rows

def real_sites():
    frozen=json.loads((d.R/'reports/lea16-address-v50/site-admission.json').read_text())
    sites=[]
    for r in frozen['sites']:
        if r['operand_widths'][0]!=32:continue
        row=dict(r)
        row['decision']='REJECT_UNROOTED_DECODE' if not r['rooted'] else 'REQUIRES_ALL_ENTRY_SYMBOLIC_CFG_PROOF'
        row['reasons']=[label for label,bad in [('No rooted executable instruction',not r['rooted']),
            ('PE metadata overlaps instruction',r['metadata_overlap']),('HIGHLOW relocation overlaps instruction',r['relocation_overlap']),
            ('Ambiguous decode',r['ambiguous']),('Known interior entry',bool(r['known_interior_entries']))] if bad]
        row['context_preconditions_inferred']=False
        row['why_no_predecessor_proof']='Linear predecessors are not reachable code authority. No production state assumptions are inferred from them.' if not r['rooted'] else 'Pending complete incoming-edge proof'
        sites.append(row)
    return dict(status='REAL_SITE_ADMISSION',scope='Frozen Windows 2000 v43 media; NT4 counts are comparison context, not silently imported evidence.',
        sites=sites,rooted_sites=sum(r['rooted'] for r in sites),admitted_sites=0,
        legacy_reverse_sites='Separate default-16-bit analysis; not counted as 16-to-32 address conversion.',
        prefixed_instructions_eliminated=0,bytes_recovered=0,active_ISO_changes=0)

def main():
    O.mkdir(exist_ok=True);(O/'proofs').mkdir(exist_ok=True)
    for name,fn in [('templates',templates),('contexts',contexts),('real-sites',real_sites)]:
        data=fn()
        (O/(name+'.json')).write_text(json.dumps(data,indent=2)+'\n')
        print(name, len(data) if isinstance(data,list) else data.get('rooted_sites',data.get('shapes')),flush=True)

if __name__=='__main__':main()
