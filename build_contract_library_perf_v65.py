"""Reuse R11/NT4 graph methodology, never foreign certificates or state offsets."""
import ast,collections,dataclasses,hashlib,json
from perf_storage_v59 import R,sha
from portable_arithmetic_proofs_v56 import dependency
from contracts_perf_v65 import Claim,compose,dominators,canonical,identity,scoped_reference

O=R/'reports/performance-v65';V64=R/'reports/performance-v64/crypt-contracts'

def main():
    out=O/'contracts';out.mkdir(exist_ok=True);objects=out/'objects';objects.mkdir(exist_ok=True)
    method=R.parent/'486-optimization-lab/contracts_mdl_r11_v4.py';tree=ast.parse(method.read_text());node=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='sccs');scope={};exec(compile(ast.Module(body=[node],type_ignores=[]),str(method),'exec'),scope)
    provenance=[method,R.parent/'nt4-386-audit/contracts_v48.py',R.parent/'nt4-386-audit/consumer_summary_v47.py',R.parent/'xp486-cpuid/research/contract-pareto-v47/contract_pareto_v47.py']
    scan=json.loads((V64/'system-module-candidates-r2.json').read_text());encoding=json.loads((V64/'encoding-proofs.json').read_text());relocs=json.loads((V64/'system-module-contracts-r3.json').read_text());nodes={};catalog=[];groups=collections.defaultdict(list)
    for i,b in enumerate(encoding['bindings']):
        site=next(s for s in scan['sites'] if s['module']==b['module'] and s['image_SHA256']==b['image_SHA256'] and any(v['RVA']==b['RVA'] and v['new']==b['new'] and v['old']==b['old'] for v in s.get('alternatives',[])))
        variant=next(v for v in site['alternatives'] if v['RVA']==b['RVA'] and v['new']==b['new'] and v['old']==b['old']);family=('increment' if site['kind']==1 else 'decrement')+':'+variant['family'];group=identity(dict(operation=site['kind'],argument_family=variant['family'],outputs='memory32 update; EAX and CF dead before next relevant use'))
        query=V64/'proofs'/(b['query_SHA256']+'.smt2');assert sha(query)==b['query_SHA256'];assert sha(site['image'])==b['image_SHA256']
        domain=scoped_reference(b['module'],b['image_SHA256'],b['RVA'],site['return_RVA'],'normal local pointer and endpoint liveness, conditional on RMW and memory domain')
        root='candidate:'+str(i);deps=[]
        for name in ['ownership_lifetime','stack_aliases','memory_COW_permissions','atomicity_ordering','exceptions_recovery','indirect_entries','asynchronous_observers','loaded_image_generation']:
            key=root+':'+name;nodes[key]=Claim(domain,name);deps.append(key)
        local=root+':normal';nodes[local]=Claim(domain,'same pointer/width and local kill-before-use facts','PROVED',[dict(query_SHA256=b['query_SHA256'],site_flow=site['following'])]);deps.append(local)
        layout=root+':relocations';rr=next((r for r in relocs['sites'] if r['module']==b['module'] and r['RVA']==b['RVA'] and r['proposal']['new']==b['new']),None)
        nodes[layout]=Claim(domain,'offline exact-size relocation simulation','PROVED' if rr else 'OPEN',[dict(file=str(V64/'system-module-contracts-r3.json'),SHA256=sha(V64/'system-module-contracts-r3.json'))] if rr else []);deps.append(layout)
        nodes[root]=Claim(domain,'whole consumer integration contract','CONDITIONAL',[dict(conditional_composition_schema='v65-independent-mandatory-sides; explicit composition proof still required')],deps)
        groups[group].append(i);body=dict(id=root,group=group,semantic_family=family,module=b['module'],image_SHA256=b['image_SHA256'],RVA=b['RVA'],return_RVA=site['return_RVA'],old=b['old'],new=b['new'],bytes=len(bytes.fromhex(b['new'])),original_bytes=len(bytes.fromhex(b['old'])),exact_size=b['exact_size'],observed_UD_deliveries_v64=site['observed_UD_deliveries'],verified_completed_calls=None,frequency_generation_certified=False,query_SHA256=b['query_SHA256'],contract_ID=identity(domain),contract_closed=False,cost=None,certification_complexity=8,normal_claim=local,whole_claim=root,transitive_premises=deps,potential_bytes=len(bytes.fromhex(b['old']))-len(bytes.fromhex(b['new'])),certified_bytes=0,assigned_bytes=0,reused_bytes=0)
        digest=identity(body);(objects/(digest+'.json')).write_bytes(canonical(body));catalog.append(dict(body,object_ID=digest))
    edges={key:node.premises for key,node in nodes.items()}
    # The recovery/MM/epoch SCC deliberately remains open without an invariant proof.
    native=scoped_reference('ntoskrnl.exe',sha(R/'reports/performance-v62/active/ntoskrnl.exe'),0x53dcd,0x53dd1,'atomic32 reference handler memory and recovery')
    for name,deps in [('MM',['UD_recovery','allocation_epoch']),('UD_recovery',['MM','allocation_epoch']),('allocation_epoch',[])]:nodes[name]=Claim(native,name,premises=deps);edges[name]=deps
    result=dict(schema='W2K-v65-source-qualified-contracts',methodology=[dict(path=str(p),SHA256=sha(p)) for p in provenance],foreign_certificates_offsets_costs_or_permissions_imported=False,scope_model_SHA256=sha(R/'contracts_perf_v65.py'),claims={key:dataclasses.asdict(value) for key,value in nodes.items()},dependencies=edges,SCCs=scope['sccs'](edges),composition=compose(nodes),semantic_groups=[dict(ID=key,alternatives=ids,shared_only='operation/value lemmas; each source, layout, memory, exception and cost contract remains independent') for key,ids in groups.items()],alternatives=catalog,counts=dict(alternatives=len(catalog),sites=len({(x['module'],x['return_RVA']) for x in catalog}),modules=len({x['module'] for x in catalog}),semantic_groups=len(groups)),all_unmeasured_alternatives_retained=True,measured_Pareto_frontier=None,production_promoted=False)
    assert result['counts']['alternatives']==227 and result['counts']['sites']==36
    (out/'library.json').write_text(json.dumps(result,indent=2));print('V65_LIBRARY',result['counts'],'whole closed',sum(key.startswith('candidate:') and key.count(':')==1 for key in result['composition']['closed']),flush=True)

if __name__=='__main__':main()
