"""Attest exact patched-site/helper bytes in frozen RAM, separate from disk."""
import argparse,collections,json,struct
from perf_storage_v59 import R,OUT,sha
from perf_storage_objects_v59 import Memory,KERNEL
from portable_arithmetic_proofs_v56 import dependency

def main(runtime_label=None):
    case=OUT/'windows/am386-combined-resume';runtime=R/'reports/perf-v59-am386-combined-resume';target=case/'RUNNING-KERNEL-SITES.json'
    if runtime_label:
        assert all(c.isalnum() or c=='-' for c in runtime_label);runtime=R/'reports'/runtime_label;target=runtime/'kernel-patch-fingerprints.json'
    assert not target.exists()
    r=json.loads((runtime/'result.json').read_text());assert r['stopped_snapshot'];ram=(runtime/'guest-ram.bin').read_bytes();base=int(r['kernel_base'],16);mem=Memory(ram,int(r['CR3'],16))
    source=R/'reports/performance-v57/extension/windows-recovery/kernel-source.exe';assert sha(source)==KERNEL
    pe=dependency('pefile').PE(str(source));pe.relocate_image(base)
    inv=json.loads((R/'reports/performance-v58/atomics/inventory.json').read_text()) if (R/'reports/performance-v58/atomics/inventory.json').exists() else None
    manifest=R/'installer-v41/ntoskrnl.exe.manifest.json';m=json.loads(manifest.read_text());backend=m['direct_privileged_backend'];rows=[]
    legacy=dependency('pefile').PE(str(R/'installer-v19/ntoskrnl.exe'));legacy.relocate_image(base)
    for n,p in enumerate(backend['selected']):
        site=p['rva'];helper=p['thunk_rva'];size=p.get('patch_size',p['window_size']);body=pe.get_data(helper,len(bytes.fromhex(p['thunk_bytes'])))
        row=dict(index=n,site_RVA=site,helper_RVA=helper,helper_bytes=len(body))
        try:
            actual=mem.read(base+helper,len(body));row['helper_matches_relocated_reference']=actual==body;row['helper_RAM_SHA256']=__import__('hashlib').sha256(actual).hexdigest();old=legacy.get_data(helper,len(body));row['same_RVA_matches_legacy_v19']=actual==old
        except (ValueError,struct.error) as e:row['helper_unavailable']=str(e)
        try:
            actual=mem.read(base+site,size);selected=b'\xe9'+struct.pack('<I',(helper-site-5)&0xffffffff)+b'\x90'*(size-5);native=pe.get_data(site,size)
            row.update(site_actual=actual.hex(),site_selected=selected.hex(),site_reference=native.hex(),site_state='SELECTED' if actual==selected else 'REFERENCE_ON_DISK' if actual==native else 'DIFFERENT',flag=mem.read(base+backend['flags_rva']+n,1)[0])
        except (ValueError,struct.error) as e:row['site_unavailable']=str(e)
        rows.append(row)
    result=dict(status='FROZEN_RAM_PATCH_FINGERPRINTS',RAM_SHA256=sha(runtime/'guest-ram.bin'),result_SHA256=sha(runtime/'result.json'),reference_SHA256=KERNEL,legacy_SHA256=sha(R/'installer-v19/ntoskrnl.exe'),manifest_SHA256=sha(manifest),loaded_base=hex(base),rows=rows,summary=dict(total=len(rows),helper_matches=sum(x.get('helper_matches_relocated_reference',False) for x in rows),helper_differences=sum(x.get('helper_matches_relocated_reference') is False for x in rows),helper_unavailable=sum('helper_unavailable' in x for x in rows),legacy_helper_matches=sum(x.get('same_RVA_matches_legacy_v19',False) for x in rows),site_states=dict(collections.Counter(x.get('site_state','UNAVAILABLE') for x in rows))),whole_loaded_image_SHA256_claimed=False,functional_certification=False,disk_persistence_certification=False,scope='Present physical pages only. Full helper byte equality includes actual PE relocation at the loaded base. Unavailable pages are not mismatches; selected branch targets are checked individually. This is patch-fingerprint identity, not an assertion that mutable whole-image RAM has a file SHA256.')
    target.write_text(json.dumps(result,indent=2));print(json.dumps(result['summary'],indent=2))

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--runtime');args=ap.parse_args();main(args.runtime)
