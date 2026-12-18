"""Instantiate the normal-tail proof, without reusing integration or timing."""
import collections
from pathlib import Path
from contracts_v61 import OUT,put
from active_helpers_v58 import read,sha,dependency
from dxt_shared_v61 import candidate
import direct_386_backend as d

def main():
    inv,_,_,_,_,_,_=candidate();images={x['image_sha256']:x for x in inv['images']};helpers=collections.defaultdict(list)
    for h in inv['helpers']:helpers[h['image_sha256']].append(h)
    seed=read(OUT/'DXTMSFT/permanent-seed.json');proof=next(p for p in seed['proofs'] if p['name']=='DXT-complete-fallback-memory-and-state')
    raw_query=Path(proof['query']).read_bytes();assert sha(raw_query)==proof['sha256'];z=dependency('z3');solver=z.Solver();solver.add(z.parse_smt2_string(raw_query.decode()));assert solver.check()==z.unsat
    original=bytes.fromhex('5189c18b442404894c240459');replacement=bytes.fromhex('870424');rows=[];rejected=[]
    # The exact decoder, not only the regular expression, verifies the five instructions.
    assert [i.mnemonic for i in d.MD.disasm(original,0)]==['push','mov','mov','mov','pop']
    for record_path in (OUT/'DXTMSFT/permutation-corpus-v62/images').glob('Windows2000-*.json'):
        record=read(record_path);matches=[m for m in record['matches'] if m['family']=='stack_relay']
        if not matches:continue
        digest=record['image_sha256'];raw=Path(record['path']).read_bytes();assert sha(raw)==digest;pe=d.pefile.PE(data=raw,fast_load=True)
        for m in matches:
            at=m['RVA'];candidates=[h for h in helpers[digest] if h['start']<=at and at+len(original)<=h['end']]
            if m['old']!=original.hex() or m['new']!=replacement.hex() or len(candidates)!=1:
                rejected.append(dict(image_sha256=digest,RVA=at,reason='Different relay or ambiguous helper extent'));continue
            h=candidates[0];body=pe.get_data(h['start'],h['bytes']);assert len(body)==h['bytes']==h['end']-h['start'];offset=at-h['start'];tail=body[offset+len(original):]
            if body[offset:offset+len(original)]!=original or not tail.startswith(bytes.fromhex('ff7424049d')):
                rejected.append(dict(image_sha256=digest,RVA=at,reason='No exact common overwrite/POPFD suffix'));continue
            instructions=list(d.MD.disasm(tail,at+len(original)))
            if len(instructions)!=3 or instructions[-1].mnemonic!='ret':
                rejected.append(dict(image_sha256=digest,RVA=at,reason='Suffix contains additional unproved instructions'));continue
            changed=body[:offset]+replacement+tail
            # Prefix-relative control edges into the shifted tail cannot be inherited.
            incoming=[]
            for ins in d.MD.disasm(body[:offset],h['start']):
                if (ins.mnemonic.startswith('j') or ins.mnemonic=='call') and ins.operands and ins.operands[0].type==2:
                    target=ins.operands[0].imm
                    if at<target<h['end']:incoming.append(dict(RVA=ins.address,target=target))
            if incoming:rejected.append(dict(image_sha256=digest,RVA=at,reason='Prefix enters moved suffix',edges=incoming));continue
            rows.append(dict(project='Windows2000',image_sha256=digest,path=record['path'],helper=h['id'],helper_RVA=h['start'],relay_RVA=at,original_bytes=len(body),candidate_bytes=len(changed),candidate_hex=changed.hex(),candidate_sha256=sha(changed),consumers=len(h['sites']),purpose=h['purpose'],potential_interval=[h['start']+len(changed),h['end']],proof=proof,proof_instantiation='Exact relay plus common PUSH saved-flags/POPFD/RET suffix; identical prefix. All normal endpoint GPR and memory array equal under private ordinary stack/access completion contract.',remaining=['Entry/reference/code-reader closure','Transient stack and exception observers','Permissions, COW and concurrent mapping changes','Local whole-helper measurement for each CPU','Windows MM and integration certificate'],local_measurements=None,integration_certificate=None,certified_bytes=0,permanent=True,outside_new_candidate_budget=True))
        pe.close()
    rows.sort(key=lambda x:(-x['consumers'],x['image_sha256'],x['helper_RVA']))
    grouped=collections.defaultdict(list)
    for row in rows:grouped[row['image_sha256']].append(row['potential_interval'])
    union=0
    for intervals in grouped.values():
        merged=[]
        for start,end in sorted(intervals):
            if merged and start<=merged[-1][1]:merged[-1][1]=max(end,merged[-1][1])
            else:merged.append([start,end])
        union+=sum(end-start for start,end in merged)
    put('DXTMSFT/generalized-relays-v62.json',dict(candidates=rows,rejected=rejected,normal_tail_proof_rechecked=True,domain='Compositional normal-path candidates only; generic SMT reuse is not a transferred certificate',first_generation_candidates=len(rows),future_permanent_seed_budget_charge=0,certified_bytes=0,scope='Fresh Windows2000 images only; CPU timings and Windows observations are not copied from DXTMSFT',potential_space_sum_not_allocatable=sum(x['original_bytes']-x['candidate_bytes'] for x in rows),potential_interval_union_by_image=union,union_is_not_allocatable_or_whole_system_saving=True))
    print('Generalized relay candidates:',len(rows),'rejected:',len(rejected),'certified bytes: 0',flush=True)

if __name__=='__main__':main()
