"""Raw PE preservation, fixed-fallback address space and remaining #UD guards."""
import json,sys,collections
from pathlib import Path
import direct_386_backend as d
from pe_append_raw_v35 import checksum
R=d.R;O=R/'installer-v35'

def main():
    m=json.loads((O/'user-atomics.json').read_text());parent=json.loads((R/'installer-v34/interlocked.json').read_text());prior={x['original_sha256']:x for x in parent['modules']}
    kernels={name:json.loads((R/'installer-v34'/(name+'.manifest.json')).read_text()) for name in ('ntoskrnl.exe','ntkrnlmp.exe')};ranges={};cases=0;rows=[]
    for item in kernels['ntoskrnl.exe']['items']:
        if item.get('domain')!='user':continue
        name=item['module_name'];p=d.pefile.PE(str(R/'expanded'/item['source_path']),fast_load=True);lo=item['preferred_base'];hi=lo+p.OPTIONAL_HEADER.SizeOfImage
        hi=max(hi,max((x['original_base']+x['image_size'] for x in parent['modules'] if x['module']==name),default=0));ranges[(name,lo)]=max(ranges.get((name,lo),0),hi)
    nt=parent['ntdll_selection'];assert d.sha(Path(nt['path']).read_bytes())==nt['sha256']==m['ntdll_selection']['sha256'];nt_raw=Path(nt['path']).read_bytes();assert checksum(nt_raw)==d.pefile.PE(data=nt_raw,fast_load=True).OPTIONAL_HEADER.CheckSum
    for row in m['modules']:
        raw=Path(row['path']).read_bytes();source=Path(row['source']).read_bytes();assert d.sha(raw)==row['sha256'] and d.sha(source)==row['original_sha256']
        p=d.pefile.PE(data=source);q=d.pefile.PE(data=raw,fast_load=True)
        assert checksum(raw)==q.OPTIONAL_HEADER.CheckSum==q.generate_checksum()
        for section in p.sections:
            assert q.get_data(section.VirtualAddress,section.SizeOfRawData)==p.get_data(section.VirtualAddress,section.SizeOfRawData)
        assert [(e.rva,e.type) for b in p.DIRECTORY_ENTRY_BASERELOC for e in b.entries]==[(e.rva,e.type) for b in d.pefile.PE(data=raw).DIRECTORY_ENTRY_BASERELOC for e in b.entries]
        baseline_size=prior.get(row['original_sha256'],{}).get('image_size',p.OPTIONAL_HEADER.SizeOfImage);base=row['original_base'];end=base+row['image_size']
        for (name,lo),hi in ranges.items():
            if name==row['module'] or name.endswith('.exe') and row['module'].endswith('.exe'):continue
            before=base<hi and base+baseline_size>lo;after=base<hi and end>lo
            assert not after or before,('New preferred range collision with fixed-address fallback module',row['module'],name,hex(end))
        rows.append(dict(module=row['module'],sha256=row['sha256'],original_section_bytes_preserved=True,raw_checksum_valid=True,relocations_preserved=True));cases+=1
    # Exercise the unchanged handler using the final v34 kernels. No image
    # header/checksum acceptance is removed just to accommodate larger DLLs.
    sys.argv=[__file__,'--iteration=32'];g={'__file__':str(R/'test_kernel_386.py')};src=(R/'test_kernel_386.py').read_text();exec(compile(src.split('results=[]')[0],'existing-handler-tests','exec'),g)
    tested=[]
    for name,meta in kernels.items():
        raw=(R/'installer-v34'/name).read_bytes();assert d.sha(raw)==meta['output_sha256'];p=d.pefile.PE(data=raw);ex={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
        for row in m['modules']:
            items=[x for x in meta['items'] if x.get('domain')=='user' and x['module']['sha256']==row['original_sha256']]
            if not items:continue
            assert all(not x.get('header_guard') for x in items);q=d.pefile.PE(row['path'],fast_load=True);chosen={}
            for item in items:
                assert q.get_data(item['rva'],item['size']).hex()==item['bytes']
                if not any(z['rva']<=item['rva']<z['rva']+z['window_size'] for z in row['selected']) and not item.get('instruction_relocations'):chosen.setdefault(item['op'],item)
            count=0
            for item in chosen.values():
                for seed in range(4):g['trial'](meta,raw,ex,item,seed);count+=1
                if 'memory' in item:
                    for guard in ('pde_missing','pte_missing','readonly','cow','bytes'):g['trial'](meta,raw,ex,item,1,guard);count+=1
            tested.append(dict(kernel=name,module=row['module'],remaining_operation_classes=list(chosen),cases=count,passed=True));cases+=count
    result=dict(status='PASS',cases=cases,images=rows,remaining_handler_tests=tested,kernels_and_ntdll_unchanged=True,
        no_new_preferred_range_collision_with_fixed_user_fallbacks=True,source_section_bytes_and_relocations_preserved=True,
        scope='Raw-byte checksums independently cross-checked with fast-load PE; no parsed-directory serialization; exact remaining opcode guards and representative #UD/#PF behavior. Address-range check is static, not live loader validation.',vm_modified=False)
    (R/'reports/iteration35-image-compatibility-tests.json').write_text(json.dumps(result,indent=2)+'\n');print(cases,'raw image / remaining fallback cases PASS',flush=True)
if __name__=='__main__':main()
