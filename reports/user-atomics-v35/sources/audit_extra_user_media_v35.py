"""Audit any additional exact variants found only in the actual media.

Can run before the main build, or finalize its extra images afterwards. No
offset, imported function address or liveness proof is copied between DLLs.
"""
import json,collections
from pathlib import Path
import direct_386_backend as d
import dead_xadd_analysis as dead
from audit_interlocked_v34 import scan,increment_plans
from validate_user_candidates_v35 import reachable
from build_user_atomics_v35 import build
R=d.R;O=R/'installer-v35';OUT=R/'reports/user-atomics-v35';OPS={'InterlockedIncrement','InterlockedDecrement','InterlockedExchangeAdd'}

def main():
    validated=json.loads((OUT/'validated.json').read_text());index=json.loads((O/'media-index.json').read_text());bysha={x['sha256']:x for x in validated['modules']};notes=[]
    for entry in list(index['unmatched_variants']):
        path=Path(entry['path']);raw=path.read_bytes();assert d.sha(raw)==entry['source_sha256'];p=d.pefile.PE(data=raw)
        if entry['source_sha256'] in bysha:continue
        if p.OPTIONAL_HEADER.Subsystem not in (2,3) or any(p.OPTIONAL_HEADER.DATA_DIRECTORY[n].Size for n in (4,9,14)) or p.sections[-1].Characteristics&0x10000000 or p.OPTIONAL_HEADER.SectionAlignment<4096:
            notes.append(dict(path=entry['iso_path'],sha256=entry['source_sha256'],reason='No proved ordinary native user startup layout'));continue
        row=scan(entry['name'],path,entry['source_sha256']);seen,targets,roots=reachable(p);plans=[];rejected=[]
        for call in row['calls']:
            if call['name'] not in OPS or call['dll'].lower()!='kernel32.dll' or call['size']!=6 or not call['bytes'].startswith('ff15'):continue
            at=call['rva'];proof=dead.strict_proof(p,dict(rva=at,size=6,source_register='eax'))
            rel=[e.rva for b in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for e in b.entries if e.type==3 and at<=e.rva<at+6]
            if not proof['proved'] or rel!=[at+2] or at not in seen or any(at<t<at+6 for t in targets):
                rejected.append(dict(rva=at,operation=call['name'],reason='Return, fault, relocation or control-flow proof not satisfied'));continue
            plans.append(dict(kind='imported_discarded',operation=call['name'],rva=at,window_size=6,window_bytes=call['bytes'],iat_rva=call['iat_rva'],proof=proof,inherited=False,
                control_flow_evidence='Independently reached and validated in this exact media-only source variant'))
        direct,excluded=increment_plans(row)
        for plan in direct:
            if plan['rva'] not in seen or any(plan['rva']<t<plan['rva']+plan['window_size'] for t in targets):continue
            plan.update(operation='inline_inc' if plan['delta']==1 else 'inline_dec',control_flow_evidence='Exact media-only source, independently reachable')
            plans.append(plan)
        record=dict(module=row['module'],source=str(path),sha256=entry['source_sha256'],base=p.OPTIONAL_HEADER.ImageBase,subsystem=p.OPTIONAL_HEADER.Subsystem,
            dll=bool(p.FILE_HEADER.Characteristics&0x2000),existing_ranges=[],plans=plans,rejected=rejected+excluded,module_exclusions=[],reachable_instructions=len(seen),roots=len(roots),media_only_variant=True)
        notes.append(dict(module=row['module'],path=entry['iso_path'],sha256=entry['source_sha256'],plans=len(plans),static_calls=dict(collections.Counter(c['name'] for c in row['calls']))))
        if plans:
            validated['modules'].append(record);bysha[record['sha256']]=record;index['entries'].append(entry);index['unmatched_variants'].remove(entry)
            print('Extra exact variant',entry['iso_path'],len(plans),'proved sites',flush=True)
    validated.update(approved_sites=sum(len(r['plans']) for r in validated['modules']),new_sites=sum(not p.get('inherited') for r in validated['modules'] for p in r['plans']),approved_modules=len(validated['modules']),
        by_operation=dict(collections.Counter(p['operation'] for r in validated['modules'] for p in r['plans'])))
    (OUT/'validated.json').write_text(json.dumps(validated,indent=2)+'\n')
    found={x['canonical_sha256'] for x in index['entries']};index.update(matched_images=len(found),matched_occurrences=len(index['entries']),matching_sites=sum(len(bysha[h]['plans']) for h in found))
    (O/'media-index.json').write_text(json.dumps(index,indent=2)+'\n')
    report_path=OUT/'extra-media-review.json'
    if notes:report_path.write_text(json.dumps(dict(status='PASS',variants=notes),indent=2)+'\n')
    if (O/'user-atomics.json').exists():
        built=json.loads((O/'user-atomics.json').read_text());existing={m['original_sha256'] for m in built['modules']}
        for row in validated['modules']:
            if row.get('media_only_variant') and row['sha256'] not in existing:built['modules'].append(build(row,None,built['ntdll_selection']))
        built.update(selected_sites=sum(len(m['selected']) for m in built['modules']),new_sites=sum(not p.get('inherited') for m in built['modules'] for p in m['selected']),
            operations=dict(collections.Counter(p['operation'] for m in built['modules'] for p in m['selected'])))
        (O/'user-atomics.json').write_text(json.dumps(built,indent=2)+'\n')
    print('Extra media audit complete; validated images',validated['approved_modules'],flush=True)
if __name__=='__main__':main()
