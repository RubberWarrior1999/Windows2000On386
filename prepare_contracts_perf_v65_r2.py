"""Build an independent revision, preserving the executed v65 payload."""
import json
import subprocess
from perf_storage_v59 import R, sha
from build_checkpoint_probes_v58 import build
from portable_arithmetic_proofs_v56 import dependency

OUT = R / 'reports/performance-v65/revision-r2/windows'


def main():
    OUT.mkdir(parents=True, exist_ok=False)
    source = (R / 'guest_contracts_perf_v65.c').read_text()
    assert sha(R / 'guest_contracts_perf_v65.c') == json.loads(
        (R / 'reports/performance-v65/windows/build.json').read_text())['source_SHA256']
    source = source.replace('static BYTE *guard_page;',
        'static DWORD repair_armed,repair_count,repair_eip,repair_eax,repair_flags;'
        'static BYTE *repair_page;static BYTE *guard_page;')
    anchor = '    if(ro_mode){text("RO_EXCEPTION code ");'
    assert source.count(anchor) == 1
    repair = '''    if(repair_armed&&code_exception==EXCEPTION_ACCESS_VIOLATION&&
        ea>=(DWORD)repair_page&&ea<(DWORD)repair_page+4096&&
        p->ContextRecord->Eip==(DWORD)code+(repair_armed==1?0xd570:0xd573)){
        DWORD old;repair_count++;repair_eip=p->ContextRecord->Eip;
        repair_eax=p->ContextRecord->Eax;repair_flags=p->ContextRecord->EFlags;
        if(repair_count!=1||!VirtualProtect(repair_page,4096,PAGE_READWRITE,&old))
            return EXCEPTION_CONTINUE_SEARCH;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
'''
    source = source.replace(anchor, repair + anchor)
    anchor = '        lstrcpyA(command,"\\\"");'
    assert source.count(anchor) == 1
    tests = '''        {DWORD mode;for(mode=1;mode<=2;mode++){
            BYTE*region=VirtualAlloc(0,8192,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
            BYTE*saved_datum=datum;BYTE*o;
            if(!region)fatal("REPAIR_ALLOCATION_FAILED");
            o=mode==1?region+0xfec:object;
            if(mode==2)datum=region+4096;
            reset(o,0,0);repair_page=region+4096;repair_count=0;repair_armed=mode;
            if(!VirtualProtect(repair_page,4096,PAGE_NOACCESS,&ignored))fatal("REPAIR_PROTECT_FAILED");
            if(fn(o)!=datum)failures++;note(variant);repair_armed=0;
            if(repair_count!=1||get(o+12)!=1)failures++;
            text("RECOVERY variant ");hex(variant);text(" mode ");hex(mode);
            text(" faults ");hex(repair_count);text(" counter ");hex(get(o+12));
            text(" eip ");hex(repair_eip);text(" eax ");hex(repair_eax);
            text(" flags ");hex(repair_flags);text("\\n");
            datum=saved_datum;VirtualFree(region,0,MEM_RELEASE);
        }}
'''
    source = source.replace(anchor, tests + anchor)
    # A separate scheduling profile; never pool costs with the original one.
    anchor = '    v65_phase[1]=4;if(!QueryPerformanceFrequency'
    assert source.count(anchor) == 1
    source = source.replace(anchor, '    if(!SetPriorityClass(GetCurrentProcess(),HIGH_PRIORITY_CLASS)||'
        '!SetThreadPriority(GetCurrentThread(),THREAD_PRIORITY_HIGHEST))fatal("PRIORITY_FAILED");\n'
        '    text("PRIORITY class ");hex(GetPriorityClass(GetCurrentProcess()));text(" thread ");'
        'hex(GetThreadPriority(GetCurrentThread()));text("\\n");\n' + anchor)
    # Ordinary documented write-through I/O on the private log only.
    source = source.replace('CREATE_ALWAYS,0,0)', 'CREATE_ALWAYS,FILE_FLAG_WRITE_THROUGH,0)')
    target = R / 'guest_contracts_perf_v65_r2.c'
    assert not target.exists()
    target.write_text(source)
    manifest = build(target, OUT / 'profile.exe', ['-lkernel32'])
    cc = __import__('pathlib').Path(manifest['arguments'][0])
    symbols = subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),
        '--defined-only', str(OUT / 'profile.exe')], capture_output=True, text=True,
        check=True, creationflags=0x08000000).stdout
    manifest['phase_VA'] = next(int(x.split()[0], 16) for x in symbols.splitlines()
                                if x.split()[-1] == '_v65_phase')
    base = json.loads((R / 'reports/performance-v65/windows/build.json').read_text())
    manifest.update(source_SHA256=sha(target), header_SHA256=sha(R / 'consumer_fragments_v65.h'),
        blobs=base['blobs'], original_module_SHA256=base['original_module_SHA256'],
        fixture_base=base['fixture_base'], system_DLLs_patched=False,
        scheduling_profile='HIGH_PRIORITY_CLASS/HIGHEST_THREAD during measurements',
        independent_revision=True, prior_payload_preserved=True)
    pe = dependency('pefile').PE(str(OUT / 'profile.exe'))
    kernel = dependency('pefile').PE(str(R / 'reports/performance-v62/active/kernel32.dll'))
    available = {s.name.decode() for s in kernel.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
    manifest['imports'] = {d.dll.decode(): [i.name.decode() for i in d.imports]
                           for d in pe.DIRECTORY_ENTRY_IMPORT}
    assert all(k.lower() == 'kernel32.dll' for k in manifest['imports'])
    assert all(name in available for names in manifest['imports'].values() for name in names)
    (OUT / 'build.json').write_text(json.dumps(manifest, indent=2))
    print('V65_R2_BUILT', manifest['exe_sha256'], flush=True)


if __name__ == '__main__':
    main()
