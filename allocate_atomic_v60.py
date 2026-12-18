"""Bind the typed graph to staged integer closure and measured local producers."""
import collections,json,sys
from active_helpers_v58 import R,read,sha,dependency
from atomic_graph_v60 import OUT,put
from helper_closure_v59 import OUT as PREVIOUS
sys.path.insert(0,str(R.parent/'superopt-shared-ssa-v58'))
from closure_allocation import solve
GATES=['functional','entries','exceptions','atomicity','ABI','layout','reads_copies','measurement']

def main():
    inv=read(PREVIOUS/'inventory.json');graph=read(OUT/'dependency-graph.json');ranks=read(PREVIOUS/'ranked-alternatives.json');xadd=read(OUT/'XADD-compatible-proposals.json')
    helpers={h['id']:h for h in inv['helpers']};sites={s['id']:s for s in inv['sites']};nodes={n['id']:n for n in graph['nodes']};groups=graph['confirmed_SCC_components'];closure={h:'close-v60:'+g['id'] for g in groups for h in g['helpers']}
    problems=read(PREVIOUS/'integer-problems.json')['problems'];byimage={};cross=[];demands=[]
    for p in problems:
        domain=p['domain'].replace('closure-v59','closure-v60');p['domain']=domain;p['nodes']=[n for n in p['nodes'] if n['kind']!='closure'];p['regions']=[]
        for n in p['nodes']:n['domain']=domain
        for n in p.get('protected_regions',[]):n['domain']=domain
        if p['CPU']=='am386-dx40':byimage[p['image_sha256']]=p
    for g in groups:
        p=byimage[g['image_sha256']];hid='close-v60:'+g['id'];references=[]
        for edge in g['remaining_incoming_edges']:
            source=edge['source'];retired=[]
            if source.startswith('site:'):retired=['restore:'+source.removeprefix('site:')]
            elif source.startswith('helper:'):retired=[closure[source.removeprefix('helper:')]]
            references.append(dict(type=edge['kind'],source=source,retired_by=retired,graph_evidence=edge))
        references.append(dict(type='Unclosed selectors, indirect entries, code reads/copies and exceptions',retired_by=[]))
        p['nodes'].append(dict(id=hid,kind='closure',domain=p['domain'],certificate=None,gates=dict.fromkeys(GATES,False),produce_bytes=g['union_bytes'],remaining_references=references,helpers=g['helpers']))
        for number,(lo,hi) in enumerate(g['physical_intervals']):p['regions'].append(dict(id=hid+':'+str(number),domain=p['domain'],start=lo,end=hi,provided_by=hid,certified_existing=False))
    for proposal in xadd['rows']:
        if proposal['status']!='CONDITIONAL_ENDPOINT_UNSAT':continue
        s=sites[proposal['site']];p=byimage[s['image_sha256']];consumer=next(n for n in p['nodes'] if n['id']=='restore:'+s['id']);old=bytes.fromhex(s['disk']);position=proposal['instruction_RVA']-s['rva'];op=bytes.fromhex(proposal['original_instruction']);replacement=bytes.fromhex(proposal['proposal'])
        assert old[position:position+len(op)]==op
        suffix=bytes.fromhex(''.join(c['bytes'] for c in proposal['context']));end=position+len(op)+len(suffix)
        assert end<=len(old) and old[position+len(op):end]==suffix,'Needs an independently certified larger rewrite window'
        new=old[:position]+replacement+old[position+len(op):];assert len(new)==len(old)-1
        consumer.update(kind='reintegration',family='XADD',compatible_replacement=new.hex(),original_native_window=old.hex(),rewrite_window=[s['rva'],s['rva']+len(old)],produce_bytes=1,consume_bytes=0,required_bytes_status='KNOWN_INLINE_LENGTH_UNCERTIFIED_LAYOUT',inline_required_bytes=len(new),gates=dict(functional=True,entries=False,exceptions=False,atomicity=False,ABI=True,layout=False,reads_copies=False,measurement=False),endpoint_proof=proposal['proof'],placements=[],native_opcode_restore_on_386_forbidden=True)
        h=helpers[s['helper']]
        demands.append(dict(site=s['id'],module=s['module'],RVA=s['rva'],CPU='am386-dx40',old_bytes=len(old),inline_bytes=len(new),additional_space_required=0,potential_source_tail_bytes=1,helper=s['helper'],helper_body_bytes=h['bytes'],all_helper_sites=h['sites'],other_references=h['other_observed_references'],proof=proposal['proof'],cycles_saved=None,already_historical_native_add_contract=s['contract']['native_operation']=='native_add',new_integration_certificate=None))
    for rank in ranks['ranked_site_CPU_alternatives']:
        local=[h for h in helpers.values() if h['image_sha256']==rank['image_sha256']] if rank['CPU']=='am386-dx40' else []
        local.sort(key=lambda h:min(abs(rank['RVA']-h['start']),abs(rank['RVA']-(h['end']-1))))
        links=[dict(helper=h['id'],body_interval=[h['start'],h['end']],closure=closure[h['id']],sites_required=h['sites'],distance=min(abs(rank['RVA']-h['start']),abs(rank['RVA']-(h['end']-1)))) for h in local[:3]]
        cross.append(dict(alternative=rank['id'],image_sha256=rank['image_sha256'],module=rank['module'],RVA=rank['RVA'],CPU=rank['CPU'],potential_bytes=rank['bytes_potential'],PIT_saving_interval=rank['measured_saving_interval'],simultaneous_gain=rank['simultaneous_bytes_cycles'],nearest_local_active_helpers=links,local_inline_demands=[d['site'] for d in demands if d['site'].startswith(rank['image_sha256']+':') and rank['CPU']==d['CPU']],frequency=None,certified_reusable_bytes=0))
    # Cross-image possible provider reads are blockers, never imported retirement certificates.
    provider_reads=[e for e in graph['edges'] if e['kind']=='code_read_and_signature_match']
    signature_nodes={n['id']:n for n in graph['nodes'] if n['kind']=='implementation_signature'}
    for p in problems:
        for n in p['nodes']:
            if not n.get('rewrite_window'):continue
            lo,hi=n['rewrite_window']
            for e in provider_reads:
                target=nodes[e['target']]
                if target['image_sha256']==p['image_sha256'] and lo<target['end'] and target['start']<hi:
                    n.setdefault('remaining_references',[]).append(dict(type='Cross-image signature/code reader; binding and reader retirement not certified',source=e['source'],retired_by=[]))
    z=dependency('z3');results=[];directory=OUT/'allocation';directory.mkdir(exist_ok=True)
    for p in problems:
        result=solve(p,z);assert not result['selected'];formula=result.pop('SMT');name=sha(p['domain'].encode())+'.smt2';(directory/name).write_text(formula,encoding='utf-8',newline='\n');result.update(formula=str(directory/name),formula_sha256=sha(formula.encode()));results.append(result)
    put('local-space-cross-reference.json',dict(measured_pairs=104,CPU_measurements=520,alternatives=cross,inline_demands=demands,positive_measured_alternatives_with_local_active_helpers=sum(c['simultaneous_gain'] and bool(c['nearest_local_active_helpers']) for c in cross),offsets_or_costs_from_other_projects=False))
    put('integer-problems.json',dict(problems=problems,model_sha256=sha((R.parent/'superopt-shared-ssa-v58/closure_allocation.py').read_bytes()),SCC_union_ownership=True,dependency_ranks_prevent_circular_capacity=True))
    put('integer-results.json',dict(results=results,selected=0,certified_free_bytes=0,actual_file_or_memory_reduction=0,known_inline_demands=len(demands),unknown_demands_are_not_zero_cost_implementations=True))
    print('GRAPH ALLOCATION',len(problems),'domains;',len(demands),'conditional inline demands; selected 0',flush=True)

if __name__=='__main__':main()
