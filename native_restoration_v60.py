"""Local PE relocation audit and in-RAM round trips; never writes OS images."""
import collections,importlib.util,struct
from pathlib import Path
from active_helpers_v58 import R,read,sha,dependency
from atomic_graph_v60 import OUT,put
from helper_closure_v59 import OUT as PREVIOUS

DELTAS=[0,0x10000,-0x10000,0x130000,-0x130000,0x2000000,-0x2000000]

def engine():
    source=R.parent/'486-optimization-lab/pe_reloc_reuse_r6.py'
    body=source.read_bytes();dest=OUT/'source/pe_reloc_reuse_r6.py';dest.parent.mkdir(parents=True,exist_ok=True)
    if dest.exists():assert dest.read_bytes()==body,'Frozen method changed; use a new revision'
    else:dest.write_bytes(body)
    spec=importlib.util.spec_from_file_location('local_reloc_v60',dest);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module,dict(source=str(source),sha256=sha(body),frozen_copy=str(dest),foreign_offsets_or_certificates_imported=False)

def mapped(raw,delta,E,pf,independent=True):
    pe=pf.PE(data=raw,fast_load=True);base=pe.OPTIONAL_HEADER.ImageBase+delta
    E.require(0<=base and base+pe.OPTIONAL_HEADER.SizeOfImage<=0x100000000,'Invalid load base')
    if not independent:
        pe.parse_data_directories(directories=[5]);pe.relocate_image(base);return bytes(pe.get_memory_mapped_image())
    inv=E.inventory(pe,raw);mem=bytearray(pe.get_memory_mapped_image())
    for rva in inv['HIGHLOW']:
        value=struct.unpack_from('<I',mem,rva)[0];struct.pack_into('<I',mem,rva,(value+delta)&0xffffffff)
    return bytes(mem)

def window_fields(E,fields,start,end):
    touched={r for r in fields if r<end and start<r+4}
    E.require(all(start<=r and r+4<=end for r in touched),'Partial HIGHLOW crosses restoration boundary')
    return touched

def roundtrip(raw,pe,iv,sites,E,pf):
    # Synthetic disk detours only. Real selectors run AFTER loader relocation.
    patches=[];remove=set()
    for s in sites:
        native=bytes.fromhex(s['disk']);detour=bytes.fromhex(s['effective']);at=s['rva']
        E.require(pe.get_data(at,len(native))==native,'Native source mismatch')
        E.require(len(native)==len(detour),'Size mismatch')
        remove.update(window_fields(E,iv['HIGHLOW'],at,at+len(native)))
        patches.append(dict(rva=at,old=native,new=detour))
    first=E.plan(iv,remove,[],[]);derivative,allowed=E.apply(pe,raw,iv,first,patches)
    derivative=bytes(derivative);dp=pf.PE(data=derivative,fast_load=True);di=E.inventory(dp,derivative)
    restore=E.plan(di,[],remove,iv['HIGHLOW']);back=[dict(rva=p['rva'],old=p['new'],new=p['old']) for p in patches]
    restored,changed=E.apply(dp,derivative,di,restore,back);restored=bytes(restored)
    E.require(len(restored)==len(raw),'File grew')
    E.require(set(E.inventory(pf.PE(data=restored,fast_load=True),restored)['HIGHLOW'])==set(iv['HIGHLOW']),'Relocation set changed')
    E.require(all(i in allowed for i,(a,b) in enumerate(zip(raw,derivative)) if a!=b),'Unexpected detour write')
    E.require(all(i in changed for i,(a,b) in enumerate(zip(derivative,restored)) if a!=b),'Unexpected restoration write')
    # Empty ABSOLUTE words can change, so compare mapped native windows, not metadata identity.
    tested=[];skipped=[]
    for delta in DELTAS:
        base=pe.OPTIONAL_HEADER.ImageBase+delta
        if not (0<=base and base+pe.OPTIONAL_HEADER.SizeOfImage<=0x100000000):
            skipped.append(dict(delta=delta,reason='Outside 32-bit load-address domain for this image'));continue
        actual=mapped(restored,delta,E,pf);E.require(actual==mapped(restored,delta,E,pf,False),'Independent loader mismatch')
        original=mapped(raw,delta,E,pf)
        for p in patches:
            at=p['rva'];n=len(p['old']);E.require(actual[at:at+n]==original[at:at+n],'Native window relocation mismatch')
        tested.append(delta)
    E.require(0 in tested and any(d>0 for d in tested) and any(d<0 for d in tested),'Insufficient positive/negative load coverage')
    return dict(status='PASS_IN_RAM_SYNTHETIC_ROUNDTRIP',windows=len(patches),removed_then_restored_HIGHLOW=len(remove),deltas=tested,skipped_out_of_domain_deltas=skipped,file_size_preserved=True,native_windows_equal_at_all_tested_deltas=True,strict_binary_written=False,Windows_loader_or_integration_certificate=False)

def main():
    E,method=engine();pf=dependency('pefile');inv=read(PREVIOUS/'inventory.json');byimage=collections.defaultdict(list)
    for s in inv['sites']:
        if s['purpose']=='atomic_compatibility':byimage[s['image_sha256']].append(s)
    rows=[];labs=[]
    for image in inv['images']:
        sites=byimage[image['image_sha256']]
        if not sites:continue
        row=dict(module=image['module'],image_sha256=image['image_sha256'],sites=len(sites),integration_certificate=None)
        if image['raw_verification']!='fresh_raw_SHA256_verified':
            row.update(status='NO_FRESH_RAW_PROOF',limitation=image['raw_read_errors']);rows.append(row);continue
        try:
            raw=Path(image['path']).read_bytes();E.require(sha(raw)==image['image_sha256'],'Image SHA changed');pe=pf.PE(data=raw,fast_load=True);iv=E.inventory(pe,raw);windows=[]
            for s in sites:
                native=bytes.fromhex(s['disk']);E.require(pe.get_data(s['rva'],len(native))==native,'Native disk window mismatch')
                try:
                    fields=window_fields(E,iv['HIGHLOW'],s['rva'],s['rva']+len(native));windows.append(dict(site=s['id'],RVA=s['rva'],native_HIGHLOW=sorted(fields),status='NATIVE_BYTES_AND_RELOCATIONS_PRESENT',new_relocations_needed=0))
                except E.RelocError as exc:windows.append(dict(site=s['id'],RVA=s['rva'],status='BLOCKED_PARTIAL_FIELD',reason=str(exc)))
            row.update(status='LOCAL_NATIVE_RELOCATION_INVENTORY',directory_bytes=iv['directory_size'],HIGHLOW=len(iv['HIGHLOW']),windows=windows)
            if image['module'].lower() in ['dxtmsft.dll','shlwapi.dll','ntoskrnl.exe']:
                accepted={w['site'] for w in windows if w['status']=='NATIVE_BYTES_AND_RELOCATIONS_PRESENT'}
                result=roundtrip(raw,pe,iv,[s for s in sites if s['id'] in accepted],E,pf);labs.append(dict(module=image['module'],image_sha256=image['image_sha256'],**result))
        except (E.RelocError,OSError,ValueError) as exc:row.update(status='BLOCKED_NOT_CERTIFIED',reason=str(exc))
        rows.append(row)
    put('native-relocation-audit.json',dict(method=method,images=rows,laboratory_roundtrips=labs,counts=dict(collections.Counter(r['status'] for r in rows)),actual_restorations=0,warning='Do not serialize post-initialization detours with the original HIGHLOW set; selectors ran after loading. Synthetic derivative is not an installed image.',a1base_sys='No new raw image or relocation certificate. Historical snapshot evidence remains limited.'))
    print('RELOCATIONS',dict(collections.Counter(r['status'] for r in rows)),'LABS',len(labs),flush=True)

if __name__=='__main__':main()
