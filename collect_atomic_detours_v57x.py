"""Verify actual encoded atomic JMP detours from local source-bound manifests."""
import hashlib,json,sqlite3
from pathlib import Path
from portable_arithmetic_proofs_v56 import dependency
R=Path(__file__).resolve().parent;O=R/'reports/performance-v57/extension'
def main():
    pefile=dependency('pefile');cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    cache=sqlite3.connect(O/'inventory-cache.sqlite');sources={}
    for path,result in cache.execute('SELECT path,result FROM files'):
        item=json.loads(result)
        if item and item['format']=='PE':sources.setdefault(item['sha256'],Path(path))
    cache.close();manifests=set((R/'installer-v41').glob('*.json'))
    for rootname in ['nt4-386-audit','xp386-port','xp486-cpuid','server2003-386-port','server2003-sp2-audit']:
        root=R.parent/rootname
        for pattern in ['kernel-*/*.json','installer-*/*.json','patch-*/*.json','*manifest*.json','**/component.json']:
            manifests.update(root.glob(pattern))
    found={};checked=0;omitted=0
    def inspect(value,source_sha=None):
        nonlocal checked,omitted
        if isinstance(value,list):
            for child in value:inspect(child,source_sha)
            return
        if not isinstance(value,dict):return
        bound=value.get('output_sha256')
        if not bound and value.get('path'):bound=value.get('sha256')
        if bound in sources:source_sha=bound
        if source_sha and 'rva' in value and ('thunk_rva' in value or 'helper_rva' in value):
            old=value.get('bytes') or (value.get('ir') or [{}])[0].get('bytes') or value.get('window_bytes');helper=value.get('thunk_bytes') or value.get('helper_bytes')
            try:
                original=next(md.disasm(bytes.fromhex(old),value['rva'],count=1),None) if old else None
                if original and ('xadd' in original.mnemonic or 'cmpxchg' in original.mnemonic) and helper:
                    checked+=1;path=sources[source_sha];pe=pefile.PE(str(path),fast_load=True);at=value['rva'];target=value.get('thunk_rva',value.get('helper_rva'));actual=next(md.disasm(pe.get_data(at,15),at,count=1),None)
                    # A manifest plan or a native opcode is never labelled active.
                    if actual and actual.mnemonic=='jmp' and actual.operands[0].type==2 and actual.operands[0].imm==target and pe.get_data(target,len(bytes.fromhex(helper))).hex()==helper:
                        found.setdefault(source_sha,[]).append(dict(site=at,helper=target,segment=None,operation=original.mnemonic,activation='static-JMP',original_hex=bytes(original.bytes).hex(),
                            source_manifest=str(current),source_manifest_sha256=hashlib.sha256(current.read_bytes()).hexdigest(),helper_bytes_verified=True))
                    else:omitted+=1
            except (ValueError,TypeError,pefile.PEFormatError):omitted+=1
        for child in value.values():
            if isinstance(child,(dict,list)):inspect(child,source_sha)
    for current in sorted(manifests):
        try:
            raw=current.read_bytes()
            if b'thunk_rva' not in raw and b'helper_rva' not in raw:continue
            inspect(json.loads(raw))
        except (OSError,json.JSONDecodeError):continue
    directory=O/'active-atomic-detours';directory.mkdir(exist_ok=True);rows=[]
    for sha,sites in found.items():
        path=directory/(sha+'.json');unique=list({s['site']:s for s in sites}.values());payload=dict(source_sha256=sha,atomic_detours=unique,activation='Actual source bytes JMP to exact helper; not a runtime frequency claim')
        path.write_text(json.dumps(payload,indent=2));rows.append(dict(source=str(sources[sha]),source_sha256=sha,manifest=str(path),sites=len(unique)))
    result=dict(status='LOCAL_STATIC_JMP_CHECK_COMPLETE',manifest_files_considered=len(manifests),atomic_manifest_sites_checked=checked,native_or_unverified_sites_not_called_active=omitted,
        binaries=rows,total_static_active_sites=sum(r['sites'] for r in rows),live_runtime_activation_observed=False,foreign_certificates_imported=False,integrations=0)
    (O/'active-atomic-detours.json').write_text(json.dumps(result,indent=2));print('ACTUAL ATOMIC JMP AUDIT',checked,'manifest sites;',result['total_static_active_sites'],'verified static JMPs;',omitted,'plans/native/unverified omitted',flush=True)
if __name__=='__main__':main()
