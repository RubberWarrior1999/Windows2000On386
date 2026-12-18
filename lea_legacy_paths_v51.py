"""Actual NE LEA32: native16 alternatives and all bounded known-entry paths."""
import json,sys,inspect,struct
import validate_boolean_candidates_v45 as v
from validate_movzx_boundary_v46 import NT4
sys.path.insert(0,str(NT4))
import lea_preconditions_v27 as p
O=v.R/'reports/lea32-address-v51'
def main():
    legacy_path=v.R/'reports/lea-mov-v52/legacy.json';legacy=json.loads(legacy_path.read_text())
    source=inspect.getsource(p.ne_graph);source=source.replace("if target:roots[target[0]].add(target[1]);q['internal_target']=target","if target:q['internal_target']=target")
    ns=dict(p.__dict__);exec(compile(source,'v51-NE-entry-authority','exec'),ns)
    sources=json.loads((v.R/'reports/operand-prefix-v48/sources.json').read_text())['legacy'];lookup={r['path']:r for r in sources}
    for row in legacy['modules']+legacy['sites']+legacy['rooted_LEA67']:
        src=row.get('source')
        if not src:
            src=next((r['path'] for r in sources if v.d.sha(v.Path(r['path']).read_bytes())==row['sha256']),None)
        if not src:continue
        raw=v.Path(src).read_bytes();h=struct.unpack_from('<I',raw,0x3c)[0];at=h+struct.unpack_from('<H',raw,h+0x26)[0]
        row['resident_module_name']=raw[at+1:at+1+raw[at]].decode(errors='replace')
        row['source']=src;row['container_locations']=lookup[src]['locations']
    v.dump(legacy_path,legacy)
    graphs={};rows=[]
    for original in legacy['rooted_LEA67']:
        src=original['source'];mode=original['mode'];seg=original['segment'];pc=original['offset'];raw=bytes.fromhex(original['bytes'])
        if src not in graphs:graphs[src]=ns['ne_graph'](v.Path(src).read_bytes())
        graph=graphs[src]['graphs'][seg];ins=graph['instructions'];roots=graph['roots'];p.MODE[0]=mode
        options=p.proposals(raw,mode);row=dict(original,options=[],production_approved=False)
        if options:
            pred=p.edges(ins);paths,overflow=p.paths(ins,pred,roots,pc);dom,bits,iterations=p.dominators(ins,pred,roots)
            row.update(path_count=len(paths),path_limit_exceeded=overflow,
                dominators=[at for at in sorted(ins) if dom[pc]&(1<<bits[at])],unresolved_jumps=graph['unresolved_jumps'],
                mode_descriptor_verified=False)
            for option in options:
                new=bytes.fromhex(option['bytes']);results=[]
                for path in paths:
                    try:results.append(p.path_proof(ins,path,raw,new,mode))
                    except (ValueError,p.z.Z3Exception) as ex:results.append(dict(status='unsupported',reason=str(ex)))
                feasible=[x for x in results if x['status']!='infeasible_path']
                row['options'].append(dict(new=new.hex(),asm=option['asm'],paths=results,
                    all_known_paths_proved=bool(feasible) and not overflow and all(x['status']=='proved_on_path' for x in feasible),
                    production_approved=False))
        row['decision']='REJECT_NO_SAME_SIZE_NATIVE16_FORM' if not options else 'REJECT_NO_ALL_ENTRY_RUNTIME_PROOF'
        rows.append(row);print('NE PATHS',row['resident_module_name'],hex(pc),len(options),row.get('path_count'),flush=True)
    v.dump(O/'legacy-paths.json',dict(status='COMPLETE_BOUNDED_NE_PATH_RESEARCH',sites=rows,
        analysis='24-instruction backward cuts, maximum64 paths; unknown states after calls, loops and unsupported instructions. Actual branch predicates and known-entry dominators. No partial-path approval.',
        production_approved=0,ISO_changes=0,bytes_recovered=0))
if __name__=='__main__':main()
