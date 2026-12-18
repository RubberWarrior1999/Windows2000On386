"""Resolve transient source reads through independently hash-matched aliases."""
import hashlib,json
from pathlib import Path
from proof_cache_v57x import O
from portable_arithmetic_proofs_v56 import dependency

def main():
    pe=dependency('pefile');audit=json.loads((O/'foreign-GDI-import-audit.json').read_text());inventory=json.loads((O/'inventory.json').read_text());resolved=[];unresolved=[]
    for error in audit['errors']:
        item=next((i for i in inventory['images'] if error.get('path') in i['aliases']),None)
        found=None;attempts=[]
        if item:
            for alias in item['aliases']:
                try:
                    raw=Path(alias).read_bytes();digest=hashlib.sha256(raw).hexdigest();assert digest==item['sha256']
                    p=pe.PE(data=raw,fast_load=True);p.parse_data_directories(directories=[0,1]);exp=getattr(p,'DIRECTORY_ENTRY_EXPORT',None)
                    imports=[d.dll.decode(errors='replace') for d in getattr(p,'DIRECTORY_ENTRY_IMPORT',[])]
                    exports=[dict(name=e.name.decode(),RVA=e.address,ordinal=e.ordinal) for e in getattr(exp,'symbols',[]) if e.name==b'EngQuerySystemAttribute']
                    found=dict(original_error=error,verified_alias=alias,sha256=digest,imports=imports,EngQuerySystemAttribute=exports,
                      mixed=any(n.lower().startswith('win32k') for n in imports) and any(not n.lower().startswith(('win32k','dxapi','coverage','irt')) for n in imports));break
                except (OSError,AssertionError,ValueError,pe.PEFormatError) as exc:attempts.append(dict(alias=alias,error=str(exc)))
        if found:resolved.append(found)
        else:unresolved.append(dict(error=error,attempts=attempts))
    result=dict(status='ALL_SOURCE_EXCEPTIONS_RESOLVED' if not unresolved else 'SOURCE_EXCEPTIONS_REMAIN',resolved=resolved,unresolved=unresolved,
      mixed_import_images=audit['mixed_import_images']+sum(r['mixed'] for r in resolved),foreign_files_modified=False)
    (O/'foreign-GDI-import-resolution.json').write_text(json.dumps(result,indent=2));print(result['status'],len(resolved),'resolved;',len(unresolved),'unresolved',flush=True)

if __name__=='__main__':main()
