"""Automatically synthesize the real pilot windows after killing their temporary."""
import hashlib,json
from pathlib import Path
import portable_div_xchg_v57 as g
from portable_arithmetic_proofs_v56 import dependency
from portable_register_model_v57 import execute
from proof_cache_v57x import prove,O
R=Path(__file__).resolve().parent
def main():
    pefile=dependency('pefile');cs=dependency('capstone');z=dependency('z3');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    rows=[];original_atoms=g.atoms
    def grammar(*args,**kwargs):
        return [a for a in original_atoms(*args,**kwargs) if a[0] in ['mov','xchg'] or a[0]=='lea' and a[3] is None and a[4]==0]
    g.atoms=grammar
    for report in sorted((R/'reports/performance-v57/pilots').glob('*-permutations.json')):
        payload=json.loads(report.read_text())
        if not payload['candidates']:continue
        path=Path(payload['binary']);assert hashlib.sha256(path.read_bytes()).hexdigest()==payload['sha256'];pe=pefile.PE(str(path),fast_load=True)
        for row in payload['candidates']:
            # Include the actual MOV that kills ECX, and its dependent MOV EAX.
            old=pe.get_data(row['start'],10);instructions=list(md.disasm(old,0));assert len(instructions)==5 and all(i.mnemonic=='mov' and all(o.type==1 and o.size==4 for o in i.operands) for i in instructions)
            initial={r:g.form(r) for r in g.GPRS};goals=dict(initial)
            for i in instructions:goals[i.reg_name(i.operands[0].reg)]=goals[i.reg_name(i.operands[1].reg)]
            results=[]
            # Compose the independent permutation generator with the actual
            # unchanged suffix. A bounded affine search must not starve this
            # family merely because it found accumulator hybrids first.
            composed=bytes.fromhex(row['compact']['hex'])+old[len(bytes.fromhex(row['original_hex'])):]
            entry={r:z.BitVec('in_'+r,32) for r in g.GPRS};a=execute(old,entry,z,cs);b=execute(composed,entry,z,cs)
            difference=z.Or(*([a['regs'][r]!=b['regs'][r] for r in g.GPRS]+[a['flags'][f]!=b['flags'][f] for f in a['flags']]))
            context=dict(project=report.name,source_sha256=payload['sha256'],RVA=row['start'],before=old.hex(),after=composed.hex(),mode=32,
                model_sha256=hashlib.sha256((R/'portable_register_model_v57.py').read_bytes()).hexdigest(),preconditions='true',observables='all 256 GPR bits and all six flags; no memory events',exceptions='Unchanged data accesses; source entry/fetch closure pending')
            proof=prove(z,difference,context);assert proof['accepted_as_equivalence']
            results.append(dict(hex=composed.hex(),bytes=len(composed),family='permutation-with-real-suffix',operations=[],proof=proof,bytes_saved=len(old)-len(composed),measured_cycles=None))
            for size in [5,6]:
                proposal=g.synthesize({r:v for r,v in goals.items() if v!=initial[r]},size,mutable=['eax','ecx','edx','ebx'],sources=['eax','ecx','edx','ebx','esi'],multipliers=[],displacements=[],max_depth=3,max_nodes=16000)
                for candidate in proposal['candidates']:
                    raw=bytes.fromhex(candidate['hex']);entry={r:z.BitVec('in_'+r,32) for r in g.GPRS};a=execute(old,entry,z,cs);b=execute(raw,entry,z,cs)
                    difference=z.Or(*([a['regs'][r]!=b['regs'][r] for r in g.GPRS]+[a['flags'][f]!=b['flags'][f] for f in a['flags']]))
                    context=dict(project=report.name,source_sha256=payload['sha256'],RVA=row['start'],before=old.hex(),after=raw.hex(),mode=32,
                        model_sha256=hashlib.sha256((R/'portable_register_model_v57.py').read_bytes()).hexdigest(),preconditions='true',observables='all 256 GPR bits and all six flags; no memory events',
                        exceptions='No new data access; later memory operands unchanged at completed window; fetch/debug frontier changes require local closure')
                    proof=prove(z,difference,context);assert proof['result']=='unsat';results.append(dict(candidate,proof=proof,bytes_saved=len(old)-len(raw),measured_cycles=None))
            assert any(r['bytes']==5 for r in results) and any(r['bytes']==6 for r in results)
            rows.append(dict(project=report.name,binary=str(path),source_sha256=payload['sha256'],rva=row['start'],before=old.hex(),bytes=len(old),alternatives=results,
                all_final_registers_and_flags_proved=True,temporary_kill_included=True,source_memory_accesses_in_window=0,all_entries_closed=False,
                measured_Pareto_pending=True,certified_free_bytes=0,integration_approved=False))
            print('MULTI-OUTPUT SYNTHESIS',report.name,hex(row['start']),len(results),'proved alternatives',flush=True)
    (O/'real-permutation-synthesis.json').write_text(json.dumps(dict(status='FULL_WINDOW_EQUIVALENCE_PROVED_TIMING_AND_ENTRIES_PENDING',windows=rows,
        grammar='MOV, XCHG, equivalent base-only LEA; no source pattern hardcoded into the search',global_optimality_proved=False,ISO_changes=0),indent=2))
if __name__=='__main__':main()
