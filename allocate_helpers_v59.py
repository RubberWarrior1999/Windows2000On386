"""Cross local measured producers with helper closure dependencies; no patcher."""
import collections,json,sys,zlib
from pathlib import Path
from active_helpers_v58 import R,O,read,sha,dependency
from helper_closure_v59 import OUT,put
sys.path.insert(0,str(R.parent/'superopt-shared-ssa-v58'))
from closure_allocation import solve
from helper_dependencies import components
GATES=['functional','entries','exceptions','atomicity','ABI','layout','reads_copies','measurement']
def main():
    inv=read(OUT/'inventory.json');measurements=read(O/'measurements.json')['results'];ssa=read(O/'synthesis.json')['windows'];windows={(w['source_sha256'],w['rva']):w for w in ssa};ranks=[];problems={}
    certs={(c['disk_sha256'],c['contract']['CPU']):c for c in read(O/'runtime-inventory.json')['results']};state_bindings=[];state_cache={}
    protected=collections.defaultdict(list)
    for identity in inv['identity_validation_JMPs']:
        record=read(identity['manifest'])
        for part in identity['manifest_record'].strip('/').split('/'):record=record[int(part)] if isinstance(record,list) else record[part]
        body=bytes.fromhex(record['thunk_bytes']);assert sha(body)==identity['helper_sha256']
        for kind,at,size in [('identity_check_site',identity['rva'],len(bytes.fromhex(identity['actual_bytes']))),('identity_check_helper',identity['helper_rva'],len(body))]:
            protected[identity['source_sha256']].append(dict(kind=kind,start=at,end=at+size,purpose='driver identity validation',retirement_authorized=False))
    def domain(image,cpu):return 'windows2000:'+image+':'+cpu+':functional-exceptions-closure-v59'
    def problem(image,cpu):
        d=domain(image,cpu)
        if d not in problems:problems[d]=dict(domain=d,project='windows2000',image_sha256=image,CPU=cpu,nodes=[],regions=[],protected_regions=[dict(r,domain=d) for r in protected[image]])
        return problems[d]
    byimage=collections.defaultdict(list)
    for s in inv['sites']:byimage[s['image_sha256']].append(s)
    for m in measurements:
        for site in m['sites']:
            identity=site['image_sha256'];rva=site['rva'];w=windows[identity,rva];p=problem(identity,m['cpu']);pid=identity+':'+hex(rva)+':'+m['new']+':'+m['cpu']
            same=byimage[identity] if m['cpu']=='am386-dx40' else []
            nearest=min(same,key=lambda s:abs(s['rva']-rva)) if same else None
            functions=set(w['function_roots']);neighbors=[s for s in same if s['source_function'] and s['source_function']['function_root'] in functions]
            low,high=m['saving_interval'];saved=m['original_bytes']-m['new_bytes'];both=saved>0 and low>0
            binding_key=(identity,rva,m['cpu'])
            if binding_key not in state_cache:
                c=certs.get((identity,m['cpu']));binding=dict(image_sha256=identity,RVA=rva,CPU=m['cpu'],snapshot_certificate=c['certificate_id'] if c else None,state_matches={})
                if c:
                    for state in ['loaded','effective']:
                        body=zlib.decompress((Path(c['snapshots'])/(state+'.zlib')).read_bytes());assert sha(body)==c[state+'_image_sha256']
                        binding['state_matches'][state]=body[rva:rva+len(bytes.fromhex(m['old']))].hex()==m['old']
                binding['scope']='Window byte binding, not runtime frequency or integration';state_cache[binding_key]=binding;state_bindings.append(binding)
            ranking=dict(id=pid,module=site['module'],image_sha256=identity,RVA=rva,CPU=m['cpu'],old=m['old'],new=m['new'],bytes_potential=saved,cycles_saved=m['cycles_saved'],measured_saving_interval=[low,high],simultaneous_bytes_cycles=both,
                nearest_active_site=nearest['id'] if nearest else None,distance_bytes=abs(nearest['rva']-rva) if nearest else None,same_CFG_inferred_function_helpers=sorted({s['helper'] for s in neighbors}),
                frequency=None,accumulated_runtime_saving=None,proof=site['contract'],raw_PIT_sha256=m['raw_result_sha256'],runtime_window_binding=state_cache[binding_key],certified_space=0,eligible_reintegration_consumers=[],priority='bytes_and_cycles' if both else 'space_only_or_uncertain_performance')
            ranks.append(ranking)
            p['nodes'].append(dict(id=pid,kind='producer',domain=p['domain'],certificate=None,gates=dict(functional=True,entries=False,exceptions=False,atomicity=True,ABI=True,layout=False,reads_copies=False,measurement=True),
                exclusive_group=identity+':'+hex(rva),rewrite_window=[rva,rva+m['original_bytes']],produce_bytes=saved,measured_gain_millicycles=int(low*1000),RVA=rva,endpoint_proof=site['contract'],integration_blockers=['Indirect entry closure','Instruction fetch and exception PCs','Physical placement and relocation closure','Byte reads/copies and selectors'],potential_region=[rva+m['new_bytes'],rva+m['original_bytes']]))
    # Consumers are demands, never fabricated 386 implementations. Selecting
    # them needs a future local proof, local cost, addressability and placement.
    for site in inv['sites']:
        p=problem(site['image_sha256'],'am386-dx40');cid='restore:'+site['id']
        p['nodes'].append(dict(id=cid,kind='consumer',family=str(site['instruction']).upper(),domain=p['domain'],certificate=None,gates=dict.fromkeys(GATES,False),site=site['id'],consume_bytes=0,required_bytes_status='UNKNOWN_NO_PLACEMENT_ALLOWED',placements=[],compatible_replacement=None,native_opcode_restore_on_386_forbidden=True))
    deps=components(inv['helpers']);hb={h['id']:h for h in inv['helpers']};closure_ids={h:'close:'+sha(json.dumps(g).encode()) for g in deps['groups'] for h in g};closure_rows=[]
    for members in deps['groups']:
        h=hb[members[0]];p=problem(h['image_sha256'],'am386-dx40');hid=closure_ids[h['id']];references=[];intervals=[];joint_sites=[]
        for key in members:
            h=hb[key];joint_sites+=h['sites'];intervals.append((h['start'],h['end']))
            references.extend(dict(type='active_transfer',source=s,retired_by=['restore:'+s]) for s in h['sites'])
            for r in h['other_observed_references']:
                owners=deps['reference_owners'].get((key,r['source_rva']),[])
                if any(s in members for s in owners):continue # removed with this whole ownership component
                retired=sorted({closure_ids[s] for s in owners})
                references.append(dict(type=r['type'],source_rva=r['source_rva'],state=r['state'],retired_by=retired))
        references.append(dict(type='selector_and_unknown_read_copy_exception_closure',retired_by=[]))
        merged=[]
        for lo,hi in sorted(intervals):
            if merged and lo<=merged[-1][1]:merged[-1][1]=max(hi,merged[-1][1])
            else:merged.append([lo,hi])
        capacity=sum(hi-lo for lo,hi in merged)
        p['nodes'].append(dict(id=hid,kind='closure',domain=p['domain'],certificate=None,gates=dict.fromkeys(GATES,False),produce_bytes=capacity,remaining_references=references,helpers=members))
        for n,(lo,hi) in enumerate(merged):p['regions'].append(dict(id=hid+':region'+str(n),domain=p['domain'],start=lo,end=hi,provided_by=hid,certified_existing=False))
        closure_rows.append(dict(id=hid,domain=p['domain'],helpers=members,joint_retirement_sites=sorted(set(joint_sites)),physical_regions=merged,potential_body_bytes=capacity,certified_free=False))
    put('closure-components.json',dict(components=closure_rows,helper_dependency_edges=deps['edges'],mutual_dependencies_and_overlapping_owners_collapsed=True))
    ranks.sort(key=lambda r:(not r['simultaneous_bytes_cycles'],not bool(r['same_CFG_inferred_function_helpers']),-r['bytes_potential'],-r['measured_saving_interval'][0],r['id']))
    z=dependency('z3');results=[]
    for index,p in enumerate(problems.values()):
        # Candidate regions of alternative producers overlap by design. They
        # remain potential, not allocatable resources until layout is certified.
        result=solve(p,z);assert not result['selected'];formula=result.pop('SMT');key=sha(p['domain'].encode());folder=OUT/'allocation';folder.mkdir(exist_ok=True)
        (folder/(key+'.smt2')).write_text(formula);result['formula_sha256']=sha(formula.encode());result['formula']=str(folder/(key+'.smt2'));results.append(result)
    put('ranked-alternatives.json',dict(project='windows2000',measured_pairs=104,CPU_pair_measurements=520,ranked_site_CPU_alternatives=ranks,positive_bytes_cycles=sum(r['simultaneous_bytes_cycles'] for r in ranks),within_1024_of_active_site=sum(r['distance_bytes'] is not None and r['distance_bytes']<=1024 for r in ranks),observed_frequency=False))
    put('window-state-bindings.json',dict(windows=state_bindings,unknown_runtime_states=sum(not r['state_matches'] for r in state_bindings),mismatches=[r for r in state_bindings if any(not v for v in r['state_matches'].values())]))
    put('integer-problems.json',dict(problems=list(problems.values()),generic_model_sha256=sha((R.parent/'superopt-shared-ssa-v58/closure_allocation.py').read_bytes()),no_Server2003_coordinates_costs_certificates=True))
    put('identity-protected-regions.json',dict(images=dict(protected),identity_check_JMPs=16,retirement_authorized=False))
    put('integer-results.json',dict(results=results,selected=0,certified_free_bytes=0,actual_bytes_reused=0,actual_file_or_memory_reduction=0,global_optimality_over_unknown_transformations=False,reason='Local endpoint proofs and measurements do not certify entries, physical placement, selector lifetime, exceptions or byte-copy closure'))
    near=read(O/'effective-synthesis.json');div=read(O/'joint-DIV-discovery.json')
    put('SSA-cross-reference.json',dict(effective_nearby_search=near,division_discoveries=[dict(module=x['module'],image_sha256=x['source_sha256'],activation_certificate=x['activation_certificate'],discoveries=x['discoveries']) for x in div['images']],measured_window_count=len(ssa),pending_discoveries_are_not_space_producers=True))
    print('RANKED',len(ranks),'simultaneous savings',sum(r['simultaneous_bytes_cycles'] for r in ranks),'domain models',len(results),'selected0',flush=True)
if __name__=='__main__':main()
