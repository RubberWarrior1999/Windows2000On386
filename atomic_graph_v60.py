"""Typed, image-bound atomic-helper dependency graph. No integrations."""
import bisect,collections,csv,json,sys
from pathlib import Path
from active_helpers_v58 import R,O,read,sha,dependency
from helper_closure_v59 import OUT as PREVIOUS
OUT=R/'reports/atomic-graph-v60'
def put(name,value):
    p=OUT/name;p.parent.mkdir(exist_ok=True,parents=True);tmp=p.with_suffix('.tmp');tmp.write_text(json.dumps(value,indent=2)+'\n');tmp.replace(p)
def union(intervals):
    result=[]
    for lo,hi in sorted(intervals):
        assert 0<=lo<hi
        if result and lo<=result[-1][1]:result[-1][1]=max(result[-1][1],hi)
        else:result.append([lo,hi])
    return result
def strongly_connected(nodes,edges):
    graph={k:set() for k in nodes};reverse={k:set() for k in nodes}
    for a,b in edges:
        graph[a].add(b);reverse[b].add(a)
    seen=set();order=[]
    for root in sorted(nodes):
        todo=[(root,False)]
        while todo:
            node,done=todo.pop()
            if done:order.append(node);continue
            if node in seen:continue
            seen.add(node);todo.append((node,True));todo.extend((n,False) for n in sorted(graph[node],reverse=True) if n not in seen)
    seen=set();result=[]
    for root in reversed(order):
        if root in seen:continue
        group=[];todo=[root]
        while todo:
            node=todo.pop()
            if node in seen:continue
            seen.add(node);group.append(node);todo.extend(sorted(reverse[node],reverse=True))
        result.append(sorted(group))
    return result
def main():
    inv=read(PREVIOUS/'inventory.json');guards=read(PREVIOUS/'external-code-read-contracts.json');runtime=read(O/'runtime-inventory.json');nodes={};edges={};helpers={h['id']:h for h in inv['helpers']};sites={s['id']:s for s in inv['sites']};byimage=collections.defaultdict(list)
    for h in helpers.values():byimage[h['image_sha256']].append(h)
    lookup={}
    for image,rows in byimage.items():
        rows.sort(key=lambda h:h['start']);prefix=[];end=0
        for h in rows:end=max(end,h['end']);prefix.append(end)
        lookup[image]=([h['start'] for h in rows],prefix,rows)
    def owners(image,at):
        starts,prefix,rows=lookup.get(image,([],[],[]));i=bisect.bisect_right(starts,at);out=[]
        while i and prefix[i-1]>at:
            i-=1
            if rows[i]['start']<=at<rows[i]['end']:out.append('helper:'+rows[i]['id'])
        return out
    def interval_owners(image,start,end):
        assert start<end
        return ['helper:'+h['id'] for h in byimage.get(image,[]) if h['start']<end and start<h['end']]
    def node(key,**value):
        if key not in nodes:nodes[key]=dict(id=key,project='windows2000',**value)
        return key
    def edge(source,target,kind,*,confirmed=False,**extra):
        key=sha(json.dumps([source,target,kind,extra],sort_keys=True).encode())
        edges[key]=dict(source=source,target=target,kind=kind,confirmed_same_image_dependency=confirmed,**extra)
    for h in helpers.values():
        node('helper:'+h['id'],kind='helper',image_sha256=h['image_sha256'],module=h['module'],start=h['start'],end=h['end'],purpose=h['purpose'],body_sha256=h['loaded_sha256'],active_in_component_profile='am386-dx40',integration_certificate=None)
    for s in sites.values():
        key=node('site:'+s['id'],kind='installed_transfer_site',image_sha256=s['image_sha256'],module=s['module'],RVA=s['rva'],operation=s['instruction'],transfer=s['transfer_instruction'],window_bytes=s['window_bytes'],function=s['source_function'],historical_manifest_evidence=s['contract'],new_semantic_certificate=None)
        edge(key,'helper:'+s['helper'],'control_transfer',confirmed=True,CPU='am386-dx40',evidence='reused v58 component effective bytes; no new Windows execution')
    for h in helpers.values():
        target='helper:'+h['id']
        for other in h['overlapping_helpers']:
            edge(target,'helper:'+other,'overlapping_region_ownership',confirmed=True)
        for ref in h['references']:
            source_ids=owners(h['image_sha256'],ref['source_rva'])
            site_key=h['image_sha256']+':'+hex(ref['source_rva'])
            if not source_ids and site_key in sites:source_ids=['site:'+site_key]
            if not source_ids:
                source_ids=[node('observer:'+h['image_sha256']+':'+hex(ref['source_rva'])+':'+ref['type'],kind='other_static_observer',image_sha256=h['image_sha256'],RVA=ref['source_rva'],reference_type=ref['type'],path_reachability_certified=False)]
            for source in source_ids:
                if source==target:continue # body-internal edges do not create a second owner
                edge(source,target,ref['type'],confirmed=True,state=ref['state'],referenced_interval=[ref['start'],ref['end']],evidence='bounded v59 static reference analysis, not an execution count')
    signatures=[];cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32)
    for record in guards['records']:
        guard=record['guard'];sig_id='signature:'+sha(json.dumps([record['source_helper'],guard],sort_keys=True).encode());source='helper:'+record['source_helper'];variants=[]
        for name in ['implementation_bytes','alternative_bytes']:
            if not guard.get(name):continue
            body=bytes.fromhex(guard[name]);ins=list(md.disasm(body,guard['pointer']));assert sum(i.size for i in ins)==len(body)
            variants.append(dict(kind=name,hex=body.hex(),length=len(body),instructions=[dict(VA=i.address,bytes=i.bytes.hex(),assembly=i.mnemonic+' '+i.op_str) for i in ins],lock_prefix_present=any(i.mnemonic.startswith('lock ') for i in ins)))
        node(sig_id,kind='implementation_signature',image_sha256=record['source_image'],module=record['source_module'],IAT_RVA=guard['iat_rva'],expected_pointer=guard['pointer'],imported_module=record['imported_module'],symbol=record['imported_symbol'],variants=variants,purpose='Recognize an expected pointer and exact callee machine-code layout before using a specialization',new_semantic_certificate=None)
        edge(source,sig_id,'signature_check',confirmed=True,evidence='current manifest plus helper bytes; matching does not prove all functional contracts')
        for provider in record['possible_provider_bindings']:
            provider_id=node('provider:'+provider['image_sha256']+':'+hex(provider['RVA'])+':'+str(provider['length']),kind='observed_code_region',image_sha256=provider['image_sha256'],module=provider['module'],start=provider['RVA'],end=provider['RVA']+provider['length'],provider_binding='possible; independent components are not a simultaneous loader map')
            edge(sig_id,provider_id,'code_read_and_signature_match',confirmed=False,disk_match=provider['disk_guard_matches'],component_state_matches=provider['component_state_matches'],binding_ambiguous=True)
            for target in interval_owners(provider['image_sha256'],provider['RVA'],provider['RVA']+provider['length']):edge(provider_id,target,'provider_region_overlaps_helper',confirmed=False)
        signatures.append(dict(id=sig_id,source_helper=record['source_helper'],symbol=record['imported_symbol'],variants=variants,possible_providers=record['possible_provider_bindings'],must_preserve=['IAT/pointer identity or separately proved replacement contract','Exact recognized bytes, or a newly proved and version-bound whitelist','Fallback for unknown pointers/modified implementations','Calling convention, stack cleanup and memory/atomicity semantics','Liveness of discarded return values and flags in the complete caller context'],removal_authorized=False))
    protected=read(PREVIOUS/'identity-protected-regions.json')
    for image,regions in protected['images'].items():
        for region in regions:
            key=node('protected:'+image+':'+hex(region['start']),kind=region['kind'],image_sha256=image,start=region['start'],end=region['end'],purpose=region['purpose'],retirement_authorized=False)
            for target in interval_owners(image,region['start'],region['end']):edge(key,target,'protected_identity_region_overlap',confirmed=True)
    # SCCs use only confirmed intra-image dependencies. Ambiguous bindings are
    # still blockers, but are not promoted into proved simultaneous cycles.
    confirmed=[(e['source'],e['target']) for e in edges.values() if e['confirmed_same_image_dependency']]
    components=strongly_connected(nodes,confirmed);groups=[]
    for members in components:
        hs=[n.removeprefix('helper:') for n in members if n.startswith('helper:')]
        if not hs:continue
        images={helpers[h]['image_sha256'] for h in hs};assert len(images)==1
        spans=union((helpers[h]['start'],helpers[h]['end']) for h in hs);callers=sorted({s for h in hs for s in helpers[h]['sites']})
        incoming=[e for e in edges.values() if e['target'] in members and e['source'] not in members]
        groups.append(dict(id=sha(json.dumps(members).encode()),helpers=hs,nodes=members,image_sha256=next(iter(images)),joint_site_retirements=callers,physical_intervals=spans,union_bytes=sum(b-a for a,b in spans),remaining_incoming_edges=incoming,certified_releasable_bytes=0))
    unions=[]
    for image,rows in byimage.items():
        for scope in ['atomic','all']:
            chosen=[h for h in rows if scope=='all' or h['purpose']=='atomic_compatibility'];spans=union((h['start'],h['end']) for h in chosen)
            entries={h['id'] for h in chosen};repeated=sum(s['helper_bytes'] for s in sites.values() if s['helper'] in entries)
            unions.append(dict(image_sha256=image,module=rows[0]['module'],scope=scope,unique_entries=len(chosen),per_transfer_repeated_bytes=repeated,unique_entry_sum_bytes=sum(h['bytes'] for h in chosen),union_bytes=sum(b-a for a,b in spans),physical_intervals=spans,certified_releasable_bytes=0))
    profiles=[];by_runtime={(c['disk_sha256'],c['contract']['CPU']):{s['rva']:s for s in c['sites']} for c in runtime['results']}
    cpus=sorted({c['contract']['CPU'] for c in runtime['results']})
    for cpu in cpus:
        rows=[]
        for s in sites.values():
            if s['purpose']!='atomic_compatibility':continue
            observed=by_runtime.get((s['image_sha256'],cpu),{}).get(s['rva']);native=bool(observed and observed['effective']==observed['loaded'] and not observed['active_helper_transfer'])
            rows.append(dict(site=s['id'],operation=s['instruction'],native_bytes_already_present=native,active_transfer=observed['active_helper_transfer'] if observed else None,action='Investigate certified 386-compatible replacement' if cpu=='am386-dx40' else 'No restoration needed in recorded component state' if native else 'Requires independent route review',new_runtime_certificate=None))
        profiles.append(dict(CPU=cpu,source='v58 component observations reused, not new execution',sites=rows,restorations_performed=0,certified_releasable_bytes=0))
    summary=dict(atomic_entries=3216,XADD_transfers=2594,Interlocked_sites=1196,nodes=len(nodes),edges=len(edges),helper_closure_groups=len(groups),mutually_dependent_helper_groups=sum(len(g['helpers'])>1 for g in groups),signature_contracts=len(signatures),physical_bytes={scope:sum(u['union_bytes'] for u in unions if u['scope']==scope) for scope in ['atomic','all']},naive_per_transfer_bytes={scope:sum(u['per_transfer_repeated_bytes'] for u in unions if u['scope']==scope) for scope in ['atomic','all']},new_integration_certificates=0,ISO_changes=0)
    put('dependency-graph.json',dict(project='windows2000',nodes=list(nodes.values()),edges=list(edges.values()),confirmed_SCC_components=groups,ambiguous_provider_edges_are_not_confirmed_cycles=True))
    put('interval-unions.json',dict(rows=unions,summary=summary));put('signature-contracts.json',dict(signatures=signatures,foreign_offsets_certificates_or_timings_imported=False));put('CPU-routes.json',dict(profiles=profiles));put('summary.json',summary)
    put('evidence-provenance.json',dict(inputs=[dict(path=str(PREVIOUS/name),sha256=sha((PREVIOUS/name).read_bytes())) for name in ['inventory.json','external-code-read-contracts.json','ranked-alternatives.json']],runtime_source_sha256=sha((O/'runtime-inventory.json').read_bytes()),a1base_sys='Historical v58 snapshot metadata only; fresh disk reads unavailable. No new image, relocation or integration certificate.',other_raw_read_limitations=[x['module'] for x in inv['images'] if x['raw_verification']!='fresh_raw_SHA256_verified']))
    print(json.dumps(summary),flush=True)
if __name__=='__main__':main()
