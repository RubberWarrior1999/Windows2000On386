"""Bind imported-atomic implementation byte guards to local provider evidence."""
import collections,json,zlib
from pathlib import Path
from active_helpers_v58 import R,O,read,sha,dependency
from helper_closure_v59 import OUT,put
def main():
    inv=read(OUT/'inventory.json');current=read(O/'inventory-activation.json');pefile=dependency('pefile');byname=collections.defaultdict(list)
    for image in current['images']:byname[image['module'].lower()].append(image)
    certs={c['disk_sha256']:c for c in read(O/'runtime-inventory.json')['results'] if c['contract']['CPU']=='am386-dx40'};images={x['image_sha256']:x for x in inv['images']};pe_cache={};snap_cache={};records=[];seen=set();errors=[]
    def pe_for(image):
        key=image.get('sha256',image.get('image_sha256'))
        if key not in pe_cache:
            raw=Path(image['path']).read_bytes();assert sha(raw)==key;pp=pefile.PE(data=raw,fast_load=True);pp.parse_data_directories(directories=[1]);pe_cache[key]=pp
        return pe_cache[key]
    for site in inv['sites']:
        guards=site['contract']['import_identity_guards']
        if not guards:continue
        try:pe=pe_for(images[site['image_sha256']])
        except (OSError,AssertionError) as e:errors.append(dict(image_sha256=site['image_sha256'],error=str(e)));continue
        imports={imp.address-pe.OPTIONAL_HEADER.ImageBase:(desc.dll.decode(errors='replace').lower(),imp.name.decode(errors='replace') if imp.name else '#'+str(imp.ordinal)) for desc in getattr(pe,'DIRECTORY_ENTRY_IMPORT',[]) for imp in desc.imports}
        for guard in guards:
            key=(site['helper'],json.dumps(guard,sort_keys=True))
            if key in seen:continue
            seen.add(key);name,symbol=imports.get(guard['iat_rva'],(None,None));choices=[bytes.fromhex(guard[k]) for k in ['implementation_bytes','alternative_bytes'] if guard.get(k)];length=max([0]+[len(b) for b in choices]);matches=[]
            for provider in byname.get(name,[]):
                try:
                    pp=pe_for(provider);rva=guard['pointer']-pp.OPTIONAL_HEADER.ImageBase
                    if not (0<=rva<pp.OPTIONAL_HEADER.SizeOfImage):continue
                    disk=pp.get_data(rva,length);item=dict(image_sha256=provider['sha256'],module=provider['module'],RVA=rva,length=length,type='external_implementation_code_read',disk_bytes=disk.hex(),disk_guard_matches=any(disk[:len(b)]==b for b in choices),component_state_matches={})
                    c=certs.get(provider['sha256'])
                    if c and c['contract']['load_base']==pp.OPTIONAL_HEADER.ImageBase:
                        if provider['sha256'] not in snap_cache:
                            blobs={s:zlib.decompress((Path(c['snapshots'])/(s+'.zlib')).read_bytes()) for s in ['loaded','effective']}
                            for state,body in blobs.items():assert sha(body)==c[state+'_image_sha256']
                            snap_cache[provider['sha256']]=blobs
                        for state,body in snap_cache[provider['sha256']].items():item['component_state_matches'][state]=any(body[rva:rva+len(b)]==b for b in choices)
                        item['component_certificate']=c['certificate_id']
                    matches.append(item)
                except (OSError,AssertionError,pefile.PEFormatError) as e:errors.append(dict(provider=provider['sha256'],error=str(e)))
            records.append(dict(project='windows2000',source_image=site['image_sha256'],source_module=site['module'],source_helper=site['helper'],guard=guard,imported_module=name,imported_symbol=symbol,possible_provider_bindings=matches,simultaneous_OS_provider_binding_certified=False,guard_removal_authorized=False))
    windows=read(O/'synthesis.json')['windows'];collisions=[]
    for record in records:
        for provider in record['possible_provider_bindings']:
            for w in windows:
                if provider['image_sha256']==w['source_sha256'] and provider['RVA']<w['rva']+w['bytes'] and w['rva']<provider['RVA']+provider['length']:
                    collisions.append(dict(source_helper=record['source_helper'],provider=provider,window_RVA=w['rva'],status='BYTE_READ_CONTRACT_REQUIRES_PROOF_OR_GUARD_UPDATE'))
    put('external-code-read-contracts.json',dict(records=records,errors=errors,measured_window_conflicts=collisions,independent_component_guard_mismatches=sum(p['component_state_matches'].get('effective') is False for r in records for p in r['possible_provider_bindings']),scope='Local code/guard comparisons; independent component snapshots do not establish simultaneous Windows load order or call frequency',identity_driver_JMPs_are_separate=True))
    print('IMPORT CODE READS',len(records),'unique helper/guard contracts;',len(collisions),'measured-window overlaps;',len(errors),'unresolved reads',flush=True)
if __name__=='__main__':main()
