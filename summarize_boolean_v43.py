"""Checkpoint summary of distinct BSWAP and Boolean investigations."""
import json,gzip,collections,csv
import direct_386_backend as d
R=d.R;O=R/'reports/boolean-v43'

def main():
    images=[];accepted=[];rejected=collections.Counter();pairs=[];counts=collections.Counter()
    for path in (O/'images').glob('*.json.gz'):
        with gzip.open(path,'rt',encoding='utf-8') as f:r=json.load(f)
        images.append(dict(module=r['module'],sha256=r['sha256'],source=r['source'],report=str(path),counts=r['counts']))
        counts.update(r['counts'])
        for c in r['candidates']:
            if not c['reasons']:accepted.append(dict(module=r['module'],sha256=r['sha256'],source=r['source'],**c))
            else:rejected.update(c['reasons'])
        for pair in r['bswap_groups']:pairs.append(dict(module=r['module'],sha256=r['sha256'],**pair))
    out=dict(status='SYMBOLIC_CHECKPOINT_NOT_INSTALLED',completed_images=len(images),images_available=3213,counts=dict(counts),modules=images,local_plans=accepted,
        rejection_reasons=dict(rejected),local_plan_bytes_upper_bound=sum(c['bytes_saved'] for c in accepted),actual_boolean_bytes_reclaimed=0,
        raw_local_bytes_not_spendable_across_blocks=True,BSWAP_fusions_applied=0,production_or_ISO_changed_by_boolean_audit=False,
        remaining='Bounded templates do not establish that all possible Boolean or BSWAP optimizations have been exhausted; all candidates require layout/loader/CPU-route and exception validation before installation')
    (O/'checkpoint.json').write_text(json.dumps(out,indent=2)+'\n')
    bs=dict(status='SEPARATE_BSWAP_PAIR_INVESTIGATION',pairs=pairs,all_pair_count=len(pairs),memory_or_control_barriers=sum(bool(x['preliminary_barrier']) for x in pairs),
        no_pairs_blindly_cancelled=True,intermediate_fault_counterexamples=str(O/'semantic-tests.json'),
        original_v41_helpers_and_486_native_routes_preserved=True,applied=0)
    (O/'bswap-pairs.json').write_text(json.dumps(bs,indent=2)+'\n')
    print('Completed images',len(images),'local plans',len(accepted),'BSWAP pairs',len(pairs),flush=True)
    for c in accepted[:10]:print(c['module'],hex(c['rva']),c['old_asm'],'->',c['new_asm'],'saved',c['bytes_saved'],'flags',c['proof']['flags_requiring_kill'],flush=True)

if __name__=='__main__':main()
