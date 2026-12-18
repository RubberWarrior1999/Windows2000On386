"""Resolve current-image aliases and certify installed selector entry bytes."""
import collections,sqlite3
from pathlib import Path
from active_helpers_v58 import R,O,read,save,sha,dependency,direct_chain
def main():
    data=read(O/'inventory.json');cs=dependency('capstone');pf=dependency('pefile');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    database=sqlite3.connect(R/'reports/performance-v57/extension/inventory-cache.sqlite');recovered=[];unresolved=[]
    for missing in data['missing_images']:
        found=None
        for (candidate,) in database.execute('SELECT path FROM files WHERE instr(result,?)>0',(missing['sha256'],)):
            path=Path(candidate)
            if not path.is_relative_to(R):continue
            if path.is_file() and sha(path.read_bytes())==missing['sha256']:found=path;break
        if found:
            row={k:v for k,v in missing.items() if k!='error'};row.update(path=str(found),original_missing_path=missing['path'],alias_fresh_hash_verified=True);recovered.append(row)
        else:unresolved.append(missing)
    database.close();data['images']+=recovered;data['missing_images']=unresolved;data['recovered_image_aliases']=recovered
    image_map={r['sha256']:r for r in data['images']};selectors=[]
    for path in (R/'installer-v41').glob('*.manifest.json'):
        doc=read(path);identity=doc.get('output_sha256');backend=doc.get('direct_privileged_backend')
        if identity not in image_map or not backend:continue
        pe=pf.PE(image_map[identity]['path'],fast_load=True);gate=backend['gate_rva'];expected=bytes.fromhex(backend['gate_bytes']);chain,_=direct_chain(pe,md,gate)
        exact=pe.get_data(gate,len(expected))==expected and bool(chain and chain[0]['target']==backend['initializer_rva'])
        entry=dict(source_sha256=identity,gate_rva=gate,gate_bytes=expected.hex(),initializer_rva=backend['initializer_rva'],exact_entry_verified=exact,
            conditional_domain=backend['cpu_selection'],manifest=str(path),runtime_activation_observed=False)
        selectors.append(entry)
        known={x['rva'] for x in backend['selected']}
        for row in data['sites']:
            if row['source_sha256']==identity and row['rva'] in known and row['helper_bytes_exact']:
                row['kernel_selector_binding']=entry
                if exact and row['classification']=='NATIVE_INSTRUCTION_PRESENT':row['classification']='CONDITIONAL_SELECTOR_NATIVE_ON_DISK'
    data['kernel_selectors']=selectors
    by_site=collections.defaultdict(list)
    for row in data['sites']:by_site[(row['source_sha256'],row['rva'])].append(row)
    ranks={name:n for n,name in enumerate(['ACTIVE_JMP_EXACT_HELPER','CONDITIONAL_SELECTOR_NATIVE_ON_DISK','NATIVE_INSTRUCTION_PRESENT','HELPER_PRESENT_ACTIVATION_UNPROVED','HISTORICAL_PLAN_NOT_MATCHING_CURRENT_BYTES'])}
    live=[]
    for alternatives in by_site.values():
        best=min(alternatives,key=lambda r:ranks[r['classification']]);live.append(dict(best,manifest_alternatives=len(alternatives)))
    data['distinct_sites']=live;data['distinct_site_counts']=dict(collections.Counter(x['classification'] for x in live));data['record_counts']=dict(collections.Counter(x['classification'] for x in data['sites']));data.pop('counts',None)
    save('inventory-activation.json',data);print('ALIASES',len(recovered),'unresolved',len(unresolved),'SITES',data['distinct_site_counts'],flush=True)
if __name__=='__main__':main()
