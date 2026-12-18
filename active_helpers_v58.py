"""Read-only inventory of locally bound Windows 2000 helper activation.

On-disk native instructions, runtime selector plans and installed direct jumps
are separate facts. No XP addresses, certificates or timings are imported.
"""
import collections,csv,hashlib,json,struct,time
import functools
from pathlib import Path
from portable_arithmetic_proofs_v56 import dependency
R=Path(__file__).resolve().parent; O=R/'reports/active-helpers-v58'
def sha(data):return hashlib.sha256(data).hexdigest()
def read(path):return json.loads(Path(path).read_text(encoding='utf-8-sig'))
def save(name,value):
    O.mkdir(parents=True,exist_ok=True);p=O/name;t=p.with_suffix(p.suffix+'.tmp');t.write_text(json.dumps(value,indent=2)+'\n');t.replace(p)
def current_rows():
    rows={x['sha256']:x for x in read(R/'reports/strength-v42/exhaustive/current-media.json')['modules']}
    for x in read(R/'installer-v43/encodings.json')['modules']:
        rows.pop(x['source_sha256'],None);rows[x['sha256']]=dict(module=x['module'],path=x['path'],sha256=x['sha256'],v43_override=True)
    return list(rows.values())
def walk(value,context=None,trail=''):
    context=dict(context or {})
    if isinstance(value,dict):
        # A new image binding replaces rather than inherits another image SHA.
        image_sha=next((value[k] for k in ['output_sha256','patched_sha256','sha256'] if isinstance(value.get(k),str) and len(value[k])==64),None)
        if image_sha:
            context.update(image_sha=image_sha,module=value.get('module',value.get('name',context.get('module'))))
            context['selector']=value.get('selector_rva',value.get('entry_rva'))
            context['hook']=value.get('hook_rva')
        if isinstance(value.get('rva'),int) and any(k in value for k in ['thunk_rva','helper_rva','stub_rva','op','operation']):yield value,context,trail
        for k,v in value.items():yield from walk(v,context,trail+'/'+k)
    elif isinstance(value,list):
        for n,v in enumerate(value):yield from walk(v,context,trail+'/'+str(n))
def direct_chain(pe,md,start,limit=8):
    chain=[];seen=set();at=start
    for _ in range(limit):
        if at in seen:return chain,'cycle'
        seen.add(at)
        try:raw=pe.get_data(at,15)
        except Exception:return chain,'unmapped_target'
        ins=next(md.disasm(raw,at,count=1),None)
        if ins is None:return chain,'undecodable'
        if ins.mnemonic!='jmp' or len(ins.operands)!=1 or ins.operands[0].type!=2:return chain,'terminal'
        target=ins.operands[0].imm & 0xffffffff;chain.append(dict(rva=at,bytes=ins.bytes.hex(),target=target));at=target
    return chain,'limit'
def main():
    began=time.monotonic();pefile=dependency('pefile');cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    images={};missing=[];manifest_hashes={};plans=collections.Counter();sites={};kernels=[]
    for row in current_rows():
        path=Path(row['path'])
        try:
            blob=path.read_bytes();assert sha(blob)==row['sha256'],'Current image hash mismatch'
            images[row['sha256']]=row
        except (OSError,AssertionError,pefile.PEFormatError) as e:missing.append(dict(row,error=str(e)))
    print('CURRENT IMAGES',len(images),'missing',len(missing),flush=True)
    @functools.lru_cache(maxsize=24)
    def image(identity):
        row=images[identity];return row,pefile.PE(row['path'],fast_load=True)
    for folder in sorted(R.glob('installer-v*')):
        for path in sorted(folder.glob('*.json')):
            try:blob=path.read_bytes();doc=json.loads(blob)
            except (OSError,ValueError):continue
            manifest_hashes[str(path)]=sha(blob)
            if isinstance(doc,dict) and doc.get('output_sha256') in images and 'config' in doc and 'shim_rva' in doc:
                row,pe=image(doc['output_sha256']);hook=doc['config']['hook'];chain,status=direct_chain(pe,md,hook)
                kernels.append(dict(module=row['module'],source_sha256=row['sha256'],manifest=str(path),hook_rva=hook,shim_rva=doc['shim_rva'],chain=chain,
                    installed_hook_to_shim=bool(chain and chain[0]['target']==doc['shim_rva']),runtime_handler_execution_observed=False,
                    catalog_items=len(doc.get('items',[])),exception_table_membership_not_inferred=True))
            for item,ctx,trail in walk(doc):
                plans['historical_manifest_records']+=1;identity=ctx.get('image_sha')
                if identity not in images:plans['unbound_or_superseded_records']+=1;continue
                row,pe=image(identity);rva=item['rva'];helper=item.get('thunk_rva',item.get('helper_rva',item.get('stub_rva')))
                hx=item.get('thunk_bytes',item.get('helper_bytes',item.get('stub_bytes','')))
                original=item.get('window_bytes',item.get('bytes',item.get('before','')))
                if not isinstance(original,str) or not isinstance(hx,str):continue
                try:original=bytes.fromhex(original);helper_bytes=bytes.fromhex(hx)
                except ValueError:continue
                try:actual=pe.get_data(rva,max(15,len(original)));offset=pe.get_offset_from_rva(rva)
                except pefile.PEFormatError:plans['unmapped_historical_RVAs']+=1;continue
                ins=next(md.disasm(actual,rva,count=1),None)
                chain,termination=direct_chain(pe,md,rva)
                try:helper_exact=bool(helper is not None and helper_bytes and pe.get_data(helper,len(helper_bytes))==helper_bytes)
                except pefile.PEFormatError:helper_exact=False
                native_exact=bool(original and actual[:len(original)]==original)
                jump_exact=bool(helper_exact and any(j['target']==helper for j in chain))
                selector=ctx.get('selector');selector_entry=bool(selector and (pe.OPTIONAL_HEADER.AddressOfEntryPoint==selector or (ctx.get('hook') is not None and any(j['target']==selector for j in direct_chain(pe,md,ctx['hook'])[0]))))
                category=('ACTIVE_JMP_EXACT_HELPER' if jump_exact else 'CONDITIONAL_SELECTOR_NATIVE_ON_DISK' if native_exact and helper_exact and selector_entry else 'NATIVE_INSTRUCTION_PRESENT' if native_exact else 'HELPER_PRESENT_ACTIVATION_UNPROVED' if helper_exact else 'HISTORICAL_PLAN_NOT_MATCHING_CURRENT_BYTES')
                key=(identity,rva,helper,sha(helper_bytes));record=dict(module=row['module'],binary=row['path'],source_sha256=identity,rva=rva,file_offset=offset,helper_rva=helper,
                    classification=category,original_bytes=original.hex(),actual_bytes=actual[:max(len(original),ins.size if ins else 0)].hex(),decoded=ins.mnemonic+' '+ins.op_str if ins else None,
                    helper_bytes_exact=helper_exact,helper_sha256=sha(helper_bytes) if helper_bytes else None,jump_chain=chain,jump_termination=termination,
                    selector_rva=selector,selector_entry_bound=selector_entry,manifest=str(path),manifest_record=trail,executable_boundary_certified=False,
                    dynamic_activation_observed=False,frequency=None,certified_free_bytes=0,integration_approved=False)
                sites[key]=record
    rows=sorted(sites.values(),key=lambda x:(x['module'],x['source_sha256'],x['rva'],x['helper_rva'] or 0))
    # #UD is an additional route, not an alternative to native bytes on disk.
    installed={k['source_sha256'] for k in kernels if k['installed_hook_to_shim']}
    for row in rows:row['UD_hook_installed_in_same_image']=row['source_sha256'] in installed;row['UD_per_site_dispatch_certified']=False
    result=dict(scope='Exact retained Windows 2000 v43 PE image inventory; static activation only',counts=dict(collections.Counter(r['classification'] for r in rows)),historical_counts=dict(plans),
        images=list(images.values()),missing_images=missing,sites=rows,UD_hooks=kernels,manifest_hashes=manifest_hashes,seconds=time.monotonic()-began,
        runtime_patching_requires_separate_guest_snapshot=True,foreign_offsets_certificates_timings_imported=False,ISO_changes=0)
    save('inventory.json',result)
    fields=['module','source_sha256','rva','file_offset','helper_rva','classification','decoded','selector_rva','selector_entry_bound','helper_bytes_exact','UD_hook_installed_in_same_image']
    with (O/'inventory.csv').open('w',newline='') as f:w=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore');w.writeheader();w.writerows(rows)
    print('INVENTORY',result['counts'],'UD',len(installed),'history',dict(plans),flush=True)
if __name__=='__main__':main()
