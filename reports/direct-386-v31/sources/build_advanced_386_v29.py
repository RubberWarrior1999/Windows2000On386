"""Extend the preserved v28 binary prototype with all validated kernel BSWAPs.

Also audit every XADD in the preserved system inventory and emit every supported
dead-result proof whose instruction/placement is validated. Originals are never
overwritten. No VM or ISO writes. Hardware-dependent copied MMX retains precise
native #UD aliases, rather than acquiring an MMX emulator.
"""
from pathlib import Path
from datetime import datetime,timezone
import json,copy,collections,sys
import direct_386_backend as d
import rewrite_blocks_386 as blocks
import dead_xadd_analysis as dead
from pe_append_386 import Image,kernel_initializer
R=d.R;ITERATION=int(next((s.split('=')[1] for s in sys.argv if s.startswith('--iteration=')),'30'));OUT=R/f'installer-v{ITERATION}';BASE=R/'installer-v28'

def plan_native_add(p,items,old):
    chosen=[];records=[];replaced=set();occupied=[]
    for item in sorted(items,key=lambda x:x['rva']):
        if item['op']!='xadd':continue
        proof=dead.analyze(p,item);row=dict(rva=item['rva'],bytes=item['bytes'],proof=proof,applied=False)
        existing=next((x for x in old if x['rva']==item['rva'] and x['op']=='xadd'),None)
        if proof['proved']:
            if existing and existing.get('native_add_dead_result'):
                row.update(applied=True,implementation='Retained validated v28 native ADD helper')
            else:
                forbidden=[(x['rva'],x['rva']+x.get('patch_size',x['window_size'])) for x in old if x is not existing]+occupied
                try:
                    plan=dead.make_plan(p,item,proof,forbidden);chosen.append(plan);replaced.add(item['rva'])
                    occupied.append((plan['rva'],plan['rva']+plan['patch_size']))
                    row.update(applied=True,implementation='Native ADD with proved dead result and up-front memory admission')
                except ValueError as ex:row['placement_rejection']=str(ex)
        records.append(row)
    return chosen,records,[x for x in old if x['rva'] not in replaced]

def build_drivers():
    assert not OUT.exists();OUT.mkdir();(OUT/'drivers').mkdir()
    source_manifest=json.loads((R/'installer-v19/ntoskrnl.exe.manifest.json').read_text())
    original_items=collections.defaultdict(list)
    for x in source_manifest['items']:
        if x.get('domain')=='driver' and not any(y['rva']==x['rva'] for y in original_items[x['module']['sha256']]):
            original_items[x['module']['sha256']].append(x)
    base=json.loads((BASE/'direct-drivers.json').read_text());rows=[];all_xadd=[]
    for previous in base['modules']:
        original_path=R/'expanded'/previous['source_path'];original=original_path.read_bytes();digest=d.sha(original)
        items=original_items[digest];assert items and digest==items[0]['module']['sha256']
        p=d.pefile.PE(data=original);old=copy.deepcopy(previous['selected'])
        native,audit,retained=plan_native_add(p,items,old)
        all_xadd.append(dict(module=previous['module'],sha256=digest,sites=audit))
        done={at for x in retained+native for at in x.get('optimized_instruction_rvas',[x['rva']])}
        swaps=[x for x in items if x['op'] in ('bswap','xadd','cmpxchg') and x['rva'] not in done]
        forbidden=[(x['rva'],x['rva']+x.get('patch_size',x['window_size'])) for x in retained+native]
        new,pending=blocks.plan_bswaps(p,swaps,forbidden) if swaps else ([],[])
        base_raw=Path(previous['path']).read_bytes() if previous.get('path') else original
        if previous.get('path'):assert d.sha(base_raw)==previous['sha256']
        if not new and not native:
            row=copy.deepcopy(previous);row.update(original_sha256=digest,bswap_total=sum(x['op']=='bswap' for x in items),bswap_pending=[x for x in pending if x['op']=='bswap'],operations_pending=pending,native_add_audit=audit)
            if previous.get('path'):
                target=OUT/'drivers'/Path(previous['path']).name;target.write_bytes(base_raw);row['path']=str(target)
            rows.append(row);print(previous['module'],'unchanged',flush=True);continue
        image=Image(base_raw);new_plans=[];aliases=[]
        for plan in native+new:
            at=image.start+d.align(len(image.blob),16)
            if plan['op']=='bswap_mmx_copy':code,alias=blocks.compile_mmx_suffix(plan,at);aliases.append(alias)
            else:code=blocks.compile_block(plan,at)
            actual=image.add(code,16);assert actual==at
            plan.update(thunk_rva=at,thunk_bytes=code.hex());new_plans.append(plan)
        plans=retained+new_plans
        iat=previous.get('cpu_count_iat')
        if iat is None:iat=image.import_pointer('ntoskrnl.exe','KeNumberProcessors')
        flags=image.reserve(max(1,len(plans)),16);at=image.start+d.align(len(image.blob),16)
        original_entry=previous.get('original_entry_rva',p.OPTIONAL_HEADER.AddressOfEntryPoint)
        assert original_entry!=0,'A non-entry-loaded image needs a separately verified loader hook'
        code=kernel_initializer(plans,at,cpu_count_iat=iat,resume=original_entry,flags_rva=flags)
        assert image.add(code,16)==at
        binary=image.finish(entry=at);q=d.pefile.PE(data=binary)
        target=OUT/'drivers'/(digest[:16]+'-'+previous['module']);target.write_bytes(binary)
        row=dict(module=previous['module'],source_path=previous['source_path'],original_sha256=digest,
                 original_checksum=p.OPTIONAL_HEADER.CheckSum,original_size=p.OPTIONAL_HEADER.SizeOfImage,
                 sha256=d.sha(binary),checksum=q.OPTIONAL_HEADER.CheckSum,image_size=q.OPTIONAL_HEADER.SizeOfImage,
                 path=str(target),selected=plans,entry_rva=at,original_entry_rva=original_entry,cpu_count_iat=iat,flags_rva=flags,
                 native_ud_aliases=aliases,native_add_audit=audit,bswap_total=sum(x['op']=='bswap' for x in items),bswap_pending=[x for x in pending if x['op']=='bswap'],operations_pending=pending,
                 selector='One family-3 / uniprocessor selection at module entry; exact two-pass byte guards',
                 overlay_policy='Preserved at original file offsets',old_source_sha256=d.sha(base_raw))
        rows.append(row)
        print(previous['module'],'new windows',len(new),'native ADD',len(native),'BSWAP pending',len(pending),flush=True)
        (OUT/'build-progress.json').write_text(json.dumps(dict(modules=rows),indent=2)+'\n')
    result=dict(iteration=ITERATION,utc=datetime.now(timezone.utc).isoformat(),modules=rows,
                bswap_pending=sum(len(x.get('bswap_pending',[])) for x in rows),
                cpu_selection='Module-entry Windows CPU classification; family 3 and one processor only',
                original_rvas_preserved=True,vm_modified=False,iso_modified=False)
    (OUT/'direct-drivers.json').write_text(json.dumps(result,indent=2)+'\n')
    (R/f'reports/iteration{ITERATION}-xadd-proofs.json').write_text(json.dumps(all_xadd,indent=2)+'\n')
    print('BSWAP PENDING',result['bswap_pending'],flush=True)
    return result

def inventory_accounting():
    inventory=json.loads((R/'reports/driver-audit-20261010T0940/inventory.json').read_text())['modules']
    validated={(r['original_sha256'],at) for r in json.loads((OUT/'direct-drivers.json').read_text())['modules'] for x in r['selected'] for at in x.get('optimized_instruction_rvas',[x['rva']])}
    rows=[]
    for mod in inventory:
        path=Path(mod['binary']);raw=path.read_bytes();assert d.sha(raw)==mod['sha256'],str(path)
        kernel_mode=mod['native_subsystem'] and not mod['name'].endswith('.exe')
        sites=[x for x in mod['sites'] if x['op'] in ('bswap','xadd')]
        rows.append(dict(name=mod['name'],sha256=mod['sha256'],kernel_mode=kernel_mode,
                         sys_image=mod['name'].endswith('.sys'),source_hash_verified=True,
                         candidates=[dict(rva=x['rva'],op=x['op'],bytes=x['bytes'],evidence=x['evidence'],
                                          status='Validated implementation catalog' if (mod['sha256'],x['rva']) in validated else
                                          'User/native executable: separate mode policy' if not kernel_mode else
                                          'Retained candidate; code-boundary/CPU-path evidence required before applying') for x in sites]))
    report=dict(status='PASS',unique_images=len(rows),sys_images=sum(x['sys_image'] for x in rows),modules=rows,
                audit_reused='Exact original inventory and preserved binaries; no unvalidated byte-pattern patching')
    (R/f'reports/iteration{ITERATION}-system-inventory-accounting.json').write_text(json.dumps(report,indent=2)+'\n')
    return report

if __name__=='__main__':
    build_drivers();inventory_accounting()
