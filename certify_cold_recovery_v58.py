"""Additive certificate of cold recovery, deliberately not a stability certificate."""
import hashlib,json
from investigate_boot_v58 import OUT
def digest(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(8<<20),b''):h.update(b)
    return h.hexdigest()
def main():
    protected=OUT/'protected-am386-explorer';cert=json.loads((protected/'MILESTONE-VERIFIED.json').read_text());assert digest(protected/'disk.img')==cert['disk_SHA256'];rows=[]
    for label in ['checkpoint-applications','checkpoint-graphics']:
        folder=OUT/'windows'/label;plan=json.loads((folder/'plan.json').read_text());r=json.loads((folder/'result.json').read_text());p=OUT/'runtime'/('v58-'+label+'-VGA-sessions.json');v=json.loads(p.read_text())
        assert plan['source_checkpoint_sha256']==cert['disk_SHA256'] and r['stopped_snapshot'] and r['checkpoint_cold_boot_Explorer'] and v['frozen'] and v['all_thirteen_match']
        states=v['physical_exact_stub_observations']+v.get('pagefile_exact_stub_observations',[]);assert any(x['state']==[1,1,3,1] for x in states)
        rows.append(dict(label=label,plan_SHA256=digest(folder/'plan.json'),result_SHA256=digest(folder/'result.json'),VGA_attestation_SHA256=digest(p),Explorer=True,state=[1,1,3,1],active_sites=13,observed_seconds=r['elapsed_seconds'],guest_logs=r['checkpoint_probe_logs'],full_test_pass=False))
    result=dict(status='TWO_INDEPENDENT_COLD_RECOVERIES_EXPLORER_VGA13',protected_disk_SHA256=cert['disk_SHA256'],protected_disk_rehashed_unchanged=True,milestone_SHA256=digest(protected/'MILESTONE-VERIFIED.json'),runs=rows,clean_shutdown=False,long_term_stability_certified=False,graphics_complete=False,applications_complete=False,ISO_changed=False,scope='Boot recovery and final VGA activation only. First mirror oracle and child-exit failure remain separate investigation; host storage pressure excludes performance certification.')
    target=OUT/'checkpoint-cold-recovery.json';assert not target.exists();target.write_text(json.dumps(result,indent=2));print(result['status'],flush=True)
if __name__=='__main__':main()
