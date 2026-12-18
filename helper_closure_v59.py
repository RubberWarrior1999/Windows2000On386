"""Image-bound helper ownership and typed-reference inventory; read-only."""
import argparse,collections,csv,hashlib,json,sys,time,zlib,functools
from pathlib import Path
from active_helpers_v58 import R,O,read,sha,dependency
sys.path.insert(0,str(R.parent/'superopt-shared-ssa-v58'))
from reference_closure import scan_pe,certify_region
OUT=R/'reports/helper-closure-v59'
def put(name,value):
    p=OUT/name;p.parent.mkdir(parents=True,exist_ok=True);t=p.with_suffix('.tmp');t.write_text(json.dumps(value,indent=2)+'\n');t.replace(p)
@functools.lru_cache(maxsize=32)
def manifest_document(path,expected_sha):
    blob=Path(path).read_bytes();assert sha(blob)==expected_sha;return json.loads(blob)
def manifest_row(cert):
    doc=manifest_document(cert['manifest'],cert['manifest_sha256'])
    if cert['contract']['selector_kind']=='kernel':return doc['direct_privileged_backend']
    def visit(x):
        if isinstance(x,dict):
            if x.get('sha256',x.get('output_sha256'))==cert['disk_sha256'] and 'selected' in x:return x
            for v in x.values():
                r=visit(v)
                if r is not None:return r
        elif isinstance(x,list):
            for v in x:
                r=visit(v)
                if r is not None:return r
    row=visit(doc)
    assert row is not None,cert['module'];return row
def build(budget=120000):
    began=time.monotonic();inv=read(O/'inventory-activation.json');runtime=read(O/'runtime-inventory.json');images={x['sha256']:x for x in inv['images']}
    pefile=dependency('pefile');cs=dependency('capstone');decoder=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32)
    all_sites=[];all_helpers=[];image_records=[]
    for cert in runtime['results']:
        if cert['contract']['CPU']!='am386-dx40' or not cert['installed_transfers']:continue
        identity=cert['disk_sha256'];row=manifest_row(cert);plans={x['rva']:x for x in row['selected']};source=images[identity]
        raw=None;errors=[]
        for candidate in dict.fromkeys([source['path'],row.get('path'),row.get('source_path')]):
            if not candidate:continue
            path=Path(candidate);path=path if path.is_absolute() else R/path
            try:
                trial=path.read_bytes()
                if sha(trial)==identity:raw=trial;source=dict(source,path=str(path));break
                errors.append(str(path)+': SHA mismatch')
            except OSError as e:errors.append(str(e))
        snapshots={n:zlib.decompress((Path(cert['snapshots'])/(n+'.zlib')).read_bytes()) for n in ['loaded','effective']}
        for n,b in snapshots.items():assert sha(b)==cert[n+'_image_sha256']
        source_status='fresh_raw_SHA256_verified'
        if raw is None:
            # A validated mapped snapshot still permits reference analysis.
            # Repack section layout ONLY in RAM for pefile directory parsing;
            # do not claim this synthetic buffer is the original disk image.
            mapped=snapshots['loaded'];headers=pefile.PE(data=mapped,fast_load=True)
            size=max(headers.OPTIONAL_HEADER.SizeOfHeaders,max(s.PointerToRawData+s.SizeOfRawData for s in headers.sections));rebuilt=bytearray(size)
            rebuilt[:headers.OPTIONAL_HEADER.SizeOfHeaders]=mapped[:headers.OPTIONAL_HEADER.SizeOfHeaders]
            for sec in headers.sections:rebuilt[sec.PointerToRawData:sec.PointerToRawData+sec.SizeOfRawData]=mapped[sec.VirtualAddress:sec.VirtualAddress+sec.SizeOfRawData]
            raw=bytes(rebuilt);source_status='raw_read_unavailable_using_verified_v58_snapshot_metadata';print('SNAPSHOT METADATA',cert['module'],errors,flush=True)
        pe=pefile.PE(data=raw,fast_load=True)
        groups={};sites=[]
        for observed in cert['sites']:
            if not observed['active_helper_transfer']:continue
            at=observed['rva'];p=plans[at];target=observed['transfer_target'];hid=identity+':'+hex(target)
            hrecord=next((h for h in row.get('helpers',[]) if h.get('rva')==target),{})
            body=bytes.fromhex(p.get('thunk_bytes',p.get('helper_bytes',hrecord.get('bytes',''))))
            assert body,'Unknown helper extent must be investigated, not guessed'
            loaded=snapshots['loaded'][target:target+len(body)];effective=snapshots['effective'][target:target+len(body)];assert loaded==effective
            sid=identity+':'+hex(at);dis=list(decoder.disasm(bytes.fromhex(observed['loaded']),at));operation=[dict(rva=i.address,bytes=i.bytes.hex(),assembly=i.mnemonic+' '+i.op_str) for i in dis]
            atomic_ops=[i for i in dis if i.mnemonic.split()[-1] in ['xadd','cmpxchg','cmpxchg8b','bswap']]
            transfer=next(decoder.disasm(bytes.fromhex(observed['effective']),at,count=1));assert transfer.mnemonic in ['jmp','call']
            helper_contract=dict(project='windows2000',image_sha256=identity,CPU='am386-dx40',processor_count=cert['contract']['processor_count'],selector_kind=cert['contract']['selector_kind'],activation_certificate=cert['certificate_id'],manifest_sha256=cert['manifest_sha256'],native_operation=p.get('op',p.get('operation',p.get('kind'))),memory=p.get('memory'),relocations=p.get('instruction_relocations',p.get('relocations')),proof=p.get('proof'),import_identity_guards=p.get('import_guards',[]),extra_byte_guards=p.get('extra_guards',[]),requirements=['atomicity and memory order','COW and permissions','page faults and recovery','ABI and stack','ring isolation','full live GPR and flags','import and implementation byte identity where guarded'],integration_certificate=None)
            site=dict(id=sid,project='windows2000',module=cert['module'],image_sha256=identity,CPU='am386-dx40',rva=at,file_offset=observed['file_offset'],helper=hid,helper_rva=target,
                purpose=observed['purpose'],instruction=atomic_ops[0].mnemonic.split()[-1] if atomic_ops else p.get('op',p.get('operation',p.get('kind',observed['operation']))),atomic_operations=[dict(instruction=i.mnemonic.split()[-1],rva=i.address,bytes=i.size) for i in atomic_ops],native_assembly=p.get('asm') or '; '.join(i.mnemonic+' '+i.op_str for i in dis),decoded_native_window=operation,
                original_instruction_bytes=atomic_ops[0].size if atomic_ops else p.get('size',dis[0].size if dis else None),window_bytes=len(bytes.fromhex(observed['effective'])),installed_transfer_bytes=transfer.size,transfer_instruction=transfer.mnemonic,helper_bytes=len(body),rva_hex=hex(at),file_offset_hex=hex(observed['file_offset']),helper_rva_hex=hex(target),
                disk=observed['disk'],loaded=observed['loaded'],effective=observed['effective'],contract=helper_contract,contract_id=sha(json.dumps(helper_contract,sort_keys=True).encode()),
                source_function=None,restoration_action=None,native_instruction_valid_on_386=False if observed['purpose'] in ['atomic_compatibility','bswap_compatibility'] else None)
            sites.append(site)
            if hid not in groups:groups[hid]=dict(id=hid,module=cert['module'],image_sha256=identity,CPU='am386-dx40',start=target,end=target+len(body),bytes=len(body),loaded_sha256=sha(loaded),purpose=observed['purpose'],sites=[],contracts=[],references=[],certified_free=False)
            assert groups[hid]['bytes']==len(body),'Conflicting helper extent'
            groups[hid]['sites'].append(sid);groups[hid]['contracts'].append(site['contract_id'])
        regions=list(groups.values());key=sha(json.dumps([identity,cert['effective_image_sha256'],cert['loaded_image_sha256'],sha((R.parent/'superopt-shared-ssa-v58/reference_closure.py').read_bytes()),budget],sort_keys=True).encode())
        cache=OUT/'references'/f'{key}.json'
        if cache.exists():analysis=read(cache)
        else:
            analysis={n:scan_pe(pe,b,cert['contract']['load_base'],regions,[s['rva'] for s in sites],cs,budget) for n,b in snapshots.items()}
            put('references/'+key+'.json',analysis)
        for site in sites:
            site['source_function']=analysis['loaded']['sites'].get(str(site['rva']))
            site['function_status']='CFG_inferred_not_PDB_and_indirect_entries_unclosed' if site['source_function'] and site['source_function']['function_root'] is not None else 'UNKNOWN_NO_FUNCTION_BOUNDARY_CERTIFICATE'
        for state,result in analysis.items():
            for ref in result['references']:
                groups[ref['region']]['references'].append(dict(ref,state=state))
        # Exact selector tables/write sites are additional lifetime users. Even
        # if no branch remains, a future initializer/recovery could reinstate it.
        for helper in regions:
            expected=set(s['rva'] for s in sites if s['helper']==helper['id'])
            helper['joint_retirement_sites']=list(helper['sites']);helper['shared_by_active_sites']=len(helper['sites'])>1
            helper['internal_references']=[r for r in helper['references'] if helper['start']<=r['source_rva']<helper['end']]
            helper['other_observed_references']=[r for r in helper['references'] if not (r['state']=='effective' and r['type']=='control_direct' and r['source_rva'] in expected)]
            helper['other_observed_references']=[r for r in helper['other_observed_references'] if not (helper['start']<=r['source_rva']<helper['end'])]
            helper['remaining_reference_classes']=dict(collections.Counter(r['type'] for r in helper['other_observed_references']))
            helper['closure_obligations']=['Replace every joint_retirement_site by separately certified 386-compatible code','Retire or preserve selector and fallback/restoration metadata','Close indirect entries, code/data reads, copies, relocations and exception uses','Resolve all overlapping helper ownership before releasing bytes']
            helper['selector_manifest_reference']=dict(manifest=cert['manifest'],sha256=cert['manifest_sha256'],retired=False)
            helper['release_certificate']=certify_region(helper['start'],helper['end'],helper['references'],{})
            helper['overlapping_helpers']=[h['id'] for h in regions if h['id']!=helper['id'] and h['start']<helper['end'] and helper['start']<h['end']]
        all_sites+=sites;all_helpers+=regions
        image_records.append(dict(module=cert['module'],image_sha256=identity,path=source['path'],raw_verification=source_status,raw_read_errors=errors,activation_certificate=cert['certificate_id'],transfers=len(sites),helpers=len(regions),reference_cache=str(cache),coverage={n:v['coverage'] for n,v in analysis.items()}))
        print('CLOSURE',cert['module'],len(sites),'sites',len(regions),'helpers',flush=True)
    assert len(all_sites)==4394;assert sum(s['purpose']=='atomic_compatibility' for s in all_sites)==4031
    bymodule=collections.defaultdict(collections.Counter)
    for site in all_sites:bymodule[(site['image_sha256'],site['module'])][str(site['instruction'])]+=1
    summary=dict(project='windows2000',transfers=len(all_sites),atomic_transfers=sum(s['purpose']=='atomic_compatibility' for s in all_sites),unique_helpers=len(all_helpers),atomic_helpers=sum(h['purpose']=='atomic_compatibility' for h in all_helpers),shared_helpers=sum(h['shared_by_active_sites'] for h in all_helpers),helper_body_bytes=sum(h['bytes'] for h in all_helpers),atomic_by_instruction=dict(collections.Counter(s['instruction'] for s in all_sites if s['purpose']=='atomic_compatibility')),function_membership_known=sum(s['source_function'] is not None and s['source_function']['function_root'] is not None for s in all_sites),image_count=len(image_records),certified_free_bytes=0,seconds=time.monotonic()-began,scope='Executed component images, not booted Windows; reference discovery is conservative and bounded')
    put('inventory.json',dict(summary=summary,sites=all_sites,helpers=all_helpers,images=image_records,identity_validation_JMPs=runtime['identity_check_JMPs'],identity_JMPs_are_not_atomic=True))
    put('by-module.json',[dict(image_sha256=k[0],module=k[1],instructions=dict(v)) for k,v in bymodule.items()]);put('summary.json',summary)
    fields=['id','module','image_sha256','rva','rva_hex','file_offset','file_offset_hex','instruction','native_assembly','purpose','original_instruction_bytes','window_bytes','transfer_instruction','installed_transfer_bytes','helper_rva','helper_rva_hex','helper_bytes','helper','contract_id','function_status']
    with (OUT/'transfers.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore');w.writeheader();w.writerows(all_sites)
    print(json.dumps(summary),flush=True)
if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--instruction-budget',type=int,default=120000);args=ap.parse_args();build(args.instruction_budget)
