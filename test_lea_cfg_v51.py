"""Executable synthetic CFGs test dominators, actual branches and all paths."""
import json,sys
import validate_boolean_candidates_v45 as v
from validate_movzx_boundary_v46 import NT4
sys.path.insert(0,str(NT4))
import lea_preconditions_v27 as p
O=v.R/'reports/lea32-address-v51'
def main():
    fixtures=[('dominating-range',
        'and ebx,32767;and esi,32767;test edx,edx;jz left;mov ebx,1;jmp site;left:mov esi,1;site:.byte 0x67,0x8d,0x00;ret',True),
        ('one-unsafe-incoming-edge',
        'test edx,edx;jz left;and ebx,32767;and esi,32767;jmp site;left:mov bx,1;site:.byte 0x67,0x8d,0x00;ret',False),
        ('correlation-through-diamond',
        'movzx ebx,bx;mov esi,65535;sub esi,ebx;test edx,edx;jz site;mov ebx,ebx;site:.byte 0x67,0x8d,0x00;ret',True)]
    rows=[]
    for name,assembly,expected in fixtures:
        raw=v.d.asm(assembly,0);ins={i.address:i for i in v.d.MD.disasm(raw,0)}
        target=next(at for at,i in ins.items() if bytes(i.bytes)==bytes.fromhex('678d00'))
        roots={0};pred=p.edges(ins);dom,bits,iterations=p.dominators(ins,pred,roots);p.MODE[0]=32
        paths,overflow=p.paths(ins,pred,roots,target);assert not overflow
        results=[p.path_proof(ins,path,bytes.fromhex('678d00'),bytes.fromhex('8d0433'),32) for path in paths]
        feasible=[r for r in results if r['status']!='infeasible_path'];assert feasible
        approved=all(r['status']=='proved_on_path' for r in feasible);assert approved==expected,(name,results)
        rows.append(dict(name=name,assembly=assembly,bytes=raw.hex(),site_offset=target,
            dominators=[at for at in sorted(ins) if dom[target]&(1<<bits[at])],iterations=iterations,
            all_feasible_paths_proved=approved,paths=results,incoming_edges=sorted(pred[target]),
            scope='Synthetic complete direct CFG, entry 0, no indirect targets; not a production code claim.'))
    v.dump(O/'CFG-tests.json',dict(status='PASS',fixtures=rows,
        methodology='Actual encoded CMP/TEST and conditional branches; backward paths with symbolic predicates, arbitrary input state, dominator intersection. One bad incoming path rejects the site.',
        provenance='Reused read-only NT4 v27 path prover and architectural model; no NT4 files or media changed.'))
    print('CFG DOMINATOR ALL-PATH PASS',len(rows),flush=True)
if __name__=='__main__':main()
