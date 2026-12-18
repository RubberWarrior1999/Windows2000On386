"""Read-only inventory-wide import audit; no foreign offsets or approvals exported."""
import collections,hashlib,json
from pathlib import Path
from portable_arithmetic_proofs_v56 import dependency
from proof_cache_v57x import O

def main():
    pe=dependency('pefile');inventory=json.loads((O/'inventory.json').read_text());rows=[];exports=[];errors=[];checked=0;considered=0
    prefixes=('nt4-','xp386-','xp486-','server2003-')
    for item in inventory['images']:
        projects=[p for p in item['projects'] if p.startswith(prefixes)]
        if not projects or item['format']!='PE':continue
        considered+=1;paths=[Path(a) for a in item['aliases'] if any(p in Path(a).parts for p in projects)]
        path=next((p for p in paths if p.exists()),None)
        if path is None:errors.append(dict(sha256=item['sha256'],reason='source missing'));continue
        try:
            raw=path.read_bytes()
            # A negative byte filter cannot establish a complete PE parse. It
            # only avoids parsing images with no possible WIN32K name at all.
            if b'win32k' not in raw.lower():continue
            digest=hashlib.sha256(raw).hexdigest()
            if digest!=item['sha256']:errors.append(dict(path=str(path),reason='inventory SHA changed',expected=item['sha256'],actual=digest));continue
            q=pe.PE(data=raw,fast_load=True);q.parse_data_directories(directories=[0,1]);checked+=1
            imp=[dict(dll=d.dll.decode(errors='replace'),symbols=[i.name.decode(errors='replace') if i.name else '#'+str(i.ordinal) for i in d.imports]) for d in getattr(q,'DIRECTORY_ENTRY_IMPORT',[])]
            names=[d['dll'].lower() for d in imp]
            if any(n.startswith('win32k') for n in names):
                other=[n for n in names if not n.startswith(('win32k','dxapi','coverage','irt'))]
                rows.append(dict(path=str(path),sha256=digest,projects=projects,aliases=[str(p) for p in paths],imports=imp,
                  WIN32K_mixed_with_non_GDI_dependencies=bool(other),non_GDI_dependencies=other,
                  direct_KeNumberProcessors=any('KeNumberProcessors' in d['symbols'] for d in imp if d['dll'].lower().startswith('ntoskrnl')),
                  disposition='EXACT_VERSION_LOADER_REVIEW_REQUIRED' if other else 'NO_MIXED_IMPORT_FOUND',
                  modified_path_hints=[str(p) for p in paths if any(word in str(p).lower() for word in ['patched','installer','candidate','output','direct','vga'])],
                  binary_modified_by_this_audit=False))
            exp=getattr(q,'DIRECTORY_ENTRY_EXPORT',None)
            if exp:
                module=q.get_string_at_rva(exp.struct.Name).decode(errors='replace')
                if module.lower()=='win32k.sys':
                    matches=[e for e in exp.symbols if e.name==b'EngQuerySystemAttribute']
                    exports.append(dict(path=str(path),sha256=digest,projects=projects,aliases=[str(p) for p in paths],export_present=bool(matches),
                      RVA=matches[0].address if matches else None,ordinal=matches[0].ordinal if matches else None,
                      first_96_bytes=q.get_data(matches[0].address,96).hex() if matches else None,
                      integration_permission=False,availability='EXACT_EXPORT_FOUND_IMPLEMENTATION_AND_INIT_STILL_REQUIRE_VERSION_LOCAL_VALIDATION' if matches else 'NOT_EXPORTED_DO_NOT_IMPORT_THIS_API'))
        except (OSError,ValueError,pe.PEFormatError) as error:errors.append(dict(path=str(path),reason=str(error)))
        if considered%500==0:print('GDI AUDIT',considered,'images;',len(rows),'GDI importers',flush=True)
    result=dict(status='READ_ONLY_IMPORT_AUDIT',inventory_sha256=hashlib.sha256((O/'inventory.json').read_bytes()).hexdigest(),PE_images_considered=considered,
      potential_WIN32K_images_hash_verified_and_parsed=checked,GDI_importers=rows,WIN32K_exports=exports,errors=errors,
      mixed_import_images=sum(r['WIN32K_mixed_with_non_GDI_dependencies'] for r in rows),
      caveat='The Windows2000 allowed-name rule is a detection heuristic for foreign kernels, not a version-local loader certificate. Presence of an export is not proof of safe initialization use.',
      foreign_files_modified=False,offsets_costs_or_integration_approval_imported=False,ISO_changes=0)
    (O/'foreign-GDI-import-audit.json').write_text(json.dumps(result,indent=2));print('GDI AUDIT COMPLETE',considered,'considered;',len(rows),'importers;',result['mixed_import_images'],'mixed;',len(exports),'WIN32K variants;',len(errors),'errors',flush=True)

if __name__=='__main__':main()
