"""All exact current-media PEs plus retained build-manifest patch evidence."""
import json,collections,time
from pathlib import Path
import direct_386_backend as d
R=d.R;O=R/'reports/reuse-v43'

def main():
    history=collections.defaultdict(set)
    def visit(obj,file):
        if isinstance(obj,dict):
            for key in ('output_sha256','patched_sha256'):
                value=obj.get(key)
                if isinstance(value,str) and len(value)==64:history[value].add(str(file))
            if obj.get('original_sha256') and obj.get('sha256')!=obj['original_sha256'] and isinstance(obj.get('sha256'),str):history[obj['sha256']].add(str(file))
            for value in obj.values():visit(value,file)
        elif isinstance(obj,list):
            for value in obj:visit(value,file)
    for folder in R.glob('installer-v*'):
        if not folder.is_dir():continue
        for path in folder.glob('*.json'):
            try:visit(json.loads(path.read_text()),path)
            except (OSError,ValueError):continue
    current={r['sha256']:r for r in json.loads((R/'reports/strength-v42/exhaustive/current-media.json').read_text())['modules']}
    for row in json.loads((R/'installer-v43/encodings.json').read_text())['modules']:
        current.pop(row['source_sha256'],None);current[row['sha256']]=dict(module=row['module'],path=row['path'],sha256=row['sha256'],current_v43_override=True)
    rows=list(current.values());patched=[];blocked=[];counts=collections.Counter();start=time.monotonic()
    for index,row in enumerate(rows):
        path=Path(row['path'])
        try:
            with path.open('rb') as f:head=f.read(16384)
        except OSError as error:blocked.append(dict(module=row['module'],path=str(path),sha256=row['sha256'],error=str(error)));continue
        p=d.pefile.PE(data=head,fast_load=True);compat=[s for s in p.sections if s.Name.startswith(b'.386')]
        counts['exact_media_PE_images']+=1
        if not compat and row['sha256'] not in history:continue
        entry=dict(**row,physical_file_bytes=path.stat().st_size,size_of_image=p.OPTIONAL_HEADER.SizeOfImage,
            virtual_image_pages=(p.OPTIONAL_HEADER.SizeOfImage+4095)//4096,preferred_base=p.OPTIONAL_HEADER.ImageBase,
            compatibility_named_sections=len(compat),build_evidence=sorted(history[row['sha256']]),resident_pages=None,
            reserved_raw_bytes=sum(s.SizeOfRawData for s in compat),reserved_virtual_bytes=sum(s.Misc_VirtualSize for s in compat),
            scope='Exact current image or retained comparison variant; evidence identifies applied PE modifications, not every byte hit in historical inventories',
            sections=[dict(name=s.Name.rstrip(b'\0').decode(errors='replace'),rva=s.VirtualAddress,raw_bytes=s.SizeOfRawData,virtual_bytes=s.Misc_VirtualSize,
                mapped_pages=(max(s.Misc_VirtualSize,s.SizeOfRawData)+4095)//4096,characteristics=hex(s.Characteristics),executable=bool(s.Characteristics&0x20000000),discardable=bool(s.Characteristics&0x2000000)) for s in p.sections])
        patched.append(entry);counts['modified_images_identified']+=1;counts['with_reserved_compatibility_section']+=bool(compat)
        if index%250==0:print('INVENTORY',index+1,'/',len(rows),'identified',len(patched),flush=True)
    result=dict(status='ACCUMULATED_PE_INVENTORY' if not blocked else 'ACCUMULATED_PE_INVENTORY_WITH_READ_FAILURES',counts=dict(counts),images=patched,unreadable=blocked,
        all_available_exact_images=len(rows),elapsed_seconds=time.monotonic()-start,physical_residency_not_inferred=True,
        section_name_does_not_prove_new_section=True,static_inline_modifications_included_when_exact_build_manifest_identifies_them=True,
        non_PE_bootloader_and_registry_changes_require_separate_inventory=True,source_ISO_hash=json.loads((R/'reports/iteration43-iso.json').read_text())['sha256'])
    (O/'accumulated-inventory.json').write_text(json.dumps(result,indent=2)+'\n');print('INVENTORY DONE',dict(counts),'unreadable',len(blocked),flush=True)

if __name__=='__main__':main()
