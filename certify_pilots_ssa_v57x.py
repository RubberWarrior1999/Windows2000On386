"""Revisit the 32 pilot discoveries using independent whole-CFG affine SSA."""
import hashlib,json
from pathlib import Path
from portable_division_audit_v57 import graphs
from ssa_division_v57x import certify,discover
R=Path(__file__).resolve().parent;O=R/'reports/performance-v57/extension'
def main():
    pilots=json.loads((R/'reports/performance-v57/portable-pilot-validation.json').read_text());rows=[]
    for pilot in pilots['pilots']:
        path=Path(pilot['binary']);assert hashlib.sha256(path.read_bytes()).hexdigest()==pilot['sha256']
        prior=json.loads(Path(pilot['division_report']).read_text());gs,_=graphs(path);certified=[];discovered=[];metadata=[]
        for graph in gs:
            selected=[row for row in prior['candidates'] if row['segment']==graph['segment']]
            certified+=certify(graph,selected)
            for width in sorted({i.operands[0].size*8 for i in graph['ins'].values() if i.mnemonic in ['div','idiv'] and i.operands[0].size in [2,4]}):
                info,found=discover(graph,width);metadata.append(info);discovered+=found
        result=dict(project=pilot['project'],source=str(path),sha256=pilot['sha256'],model_sha256=hashlib.sha256((R/'ssa_division_v57x.py').read_bytes()).hexdigest(),old_pilot_discoveries=len(prior['candidates']),
            old_preconditions_proved_for_all_modeled_entries=sum(r['all_modeled_entries_have_successful_DIV_relation'] for r in certified),
            reviewed=certified,new_SSA_discoveries=discovered,analyses=metadata,full_entry_certificates=0,integration_approvals=0,
            requirement='Known-root CFG proof is not closure of unresolved indirect or interior entries')
        target=O/'SSA-pilots'/ (pilot['project']+'.json');target.parent.mkdir(exist_ok=True);target.write_text(json.dumps(result,indent=2));rows.append(dict(project=pilot['project'],report=str(target),
            old= result['old_pilot_discoveries'],old_all_modeled_entries=result['old_preconditions_proved_for_all_modeled_entries'],SSA_discoveries=len(discovered)))
        print('SSA PILOT',pilot['project'],rows[-1],flush=True)
    (O/'SSA-pilots.json').write_text(json.dumps(dict(status='SSA_PILOTS_REVIEWED_NOT_INTEGRATION',pilots=rows,
        old_discoveries=sum(r['old'] for r in rows),all_modeled_entries_proved=sum(r['old_all_modeled_entries'] for r in rows),
        new_SSA_discoveries=sum(r['SSA_discoveries'] for r in rows),full_entry_certificates=0,integration_approvals=0),indent=2))
if __name__=='__main__':main()
