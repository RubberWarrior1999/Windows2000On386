"""Deduplicate overlapping deletion windows, source identity always retained."""
import collections,json
from synth_x86_perf_v61 import R,OUT,z
from perf_storage_v59 import sha
def main():
    producers={};reorders=[];verified={}
    for p in (OUT/'synthesis-r2').glob('*.json'):
        for site in json.loads(p.read_text()).get('sites',[]):
            old=bytes.fromhex(site['original'])
            if site['image_SHA256'] not in verified:
                from portable_arithmetic_proofs_v56 import dependency
                raw=__import__('pathlib').Path(site['source']).read_bytes();assert __import__('hashlib').sha256(raw).hexdigest()==site['image_SHA256'];verified[site['image_SHA256']]=dependency('pefile').PE(data=raw)
            assert verified[site['image_SHA256']].get_data(site['RVA'],len(old))==old
            for alt in site['result']['alternatives']:
                new=bytes.fromhex(alt['new'])
                if len(new)==len(old):reorders.append(dict(image=site['image_SHA256'],RVA=site['RVA'],timing_measured=False));continue
                prefix=0
                while prefix<min(len(old),len(new)) and old[prefix]==new[prefix]:prefix+=1
                tail=0
                while tail<min(len(old)-prefix,len(new)-prefix) and old[-1-tail]==new[-1-tail]:tail+=1
                start=site['RVA']+prefix;end=site['RVA']+len(old)-tail;replacement=new[prefix:len(new)-tail if tail else len(new)];key=(site['image_SHA256'],start,end,replacement.hex())
                producers[key]=dict(image_SHA256=site['image_SHA256'],source=site['source'],old_RVA=[start,end],replacement=replacement.hex(),potential_bytes=len(old)-len(new),certified=0,assigned=0,reused=0,consumer=None,obligations=['Compaction and relocated references','All direct and indirect/interior entries','Instruction fetch and asynchronous recovery','Code readers and selectors','Frequency and placed-context profitability'])
    x=z.BitVec('value',32);rows=[]
    for name,predicate,expected in [('mod4-neg-identity',((- (x&3))&3)!=((-x)&3),'unsat'),('intermediate-observer',x!=(x&3),'sat')]:
        solver=z.Solver();solver.add(predicate);status=str(solver.check());assert status==expected;text=solver.to_smt2();p=OUT/(name+'.smt2');p.write_text(text);rows.append(dict(name=name,status=status,SHA256=sha(p),counterexample=str(solver.model()) if status=='sat' else None))
    grouped=collections.defaultdict(list)
    for producer in producers.values():grouped[producer['image_SHA256']].append(producer)
    report=dict(status='POTENTIAL_PRODUCERS_NOT_FREE_SPACE',candidate_sources_and_PE_site_bytes_freshly_reverified=True,producers=list(producers.values()),same_size_reorder_alternatives=reorders,proofs=rows,potential_by_image={image:sum(r['potential_bytes'] for r in values) for image,values in grouped.items()},sum_across_binary_versions_is_not_installation_savings=True,certified=0,assigned=0,reused=0,active_K32_SHA256='a910aad800e041dd4f25f5838db57de674b4ef449eac79c1b513fe28a0a50ce6',active_image_producer_found=any(r['image_SHA256']=='a910aad800e041dd4f25f5838db57de674b4ef449eac79c1b513fe28a0a50ce6' for r in producers.values()))
    (OUT/'space-producers.json').write_text(json.dumps(report,indent=2));print('PRODUCERS',len(producers),report['potential_by_image'],'certified/assigned/reused 0/0/0')
if __name__=='__main__':main()
