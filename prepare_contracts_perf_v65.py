"""Owned consumer fixture from exact v64 CRYPT32 bytes; no system DLL patched."""
import json,subprocess,shutil,sys
from perf_storage_v59 import R,sha
from portable_arithmetic_proofs_v56 import dependency
from build_checkpoint_probes_v58 import build
O=R/'reports/performance-v65'

def main():
    O.mkdir(exist_ok=True);out=O/'windows'
    if '--rebuild' in sys.argv:
        assert not list((R/'reports/performance-v59/windows').glob('v65-consumer-*')),'Do not change a payload after its Windows run is prepared'
        for name in ['profile.exe','build.json']:
            if (out/name).exists():shutil.copyfile(out/name,out/(name+'.draft-'+sha(out/name)[:12]))
    else:out.mkdir(exist_ok=False)
    shutil.copyfile(R.parent.parent/'.codex/attachments/94f07ba3-e195-4e8e-b0ce-7b1554c8641a/Texto pegado.txt',O/'SOLICITUD.txt')
    p=dependency('pefile').PE(str(R/'reports/performance-v64/callers/crypt32.dll'))
    blobs=dict(function_A=p.get_data(0xd55c,38),cold_A=p.get_data(0x13577,11),window_A=p.get_data(0xd56a,6),window_B=bytes.fromhex('8d4e0cf0ff01'))
    assert blobs['window_A'].hex()=='8d460c50ffd7' and blobs['function_A'][-3:].hex()=='c20400'
    header=R/'consumer_fragments_v65.h';header.write_text('/* Source-bound private consumer; not a CRYPT32 integration. */\n'+''.join('static const BYTE '+name+'[]={'+','.join('0x%02x'%b for b in raw)+'};\n' for name,raw in blobs.items()))
    m=build(R/'guest_contracts_perf_v65.c',out/'profile.exe',['-lkernel32'])
    cc=__import__('pathlib').Path(m['arguments'][0]);nm=cc.with_name('i686-w64-mingw32-nm.exe');symbols=subprocess.run([str(nm),'--defined-only',str(out/'profile.exe')],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout
    m['phase_VA']=next(int(x.split()[0],16) for x in symbols.splitlines() if x.split()[-1]=='_v65_phase')
    m.update(source_SHA256=sha(R/'guest_contracts_perf_v65.c'),header_SHA256=sha(header),original_module_SHA256=sha(R/'reports/performance-v64/callers/crypt32.dll'),fixture_base=0x42000000,consumer_RVA=0xd55c,exact_RVA_and_alignment_maintained=True,system_DLLs_patched=False,original_handler_real_K32_target=True,clock_driver_loaded_only_in_private_clone=True,blobs={k:v.hex() for k,v in blobs.items()})
    pe=dependency('pefile').PE(str(out/'profile.exe'));k=dependency('pefile').PE(str(R/'reports/performance-v62/active/kernel32.dll'));available={s.name.decode() for s in k.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
    imports={d.dll.decode():[i.name.decode() for i in d.imports] for d in pe.DIRECTORY_ENTRY_IMPORT};assert set(x.lower() for x in imports)=={'kernel32.dll'};assert all(x in available for names in imports.values() for x in names);m['imports']=imports
    (out/'build.json').write_text(json.dumps(m,indent=2));print('V65_FIXTURE_BUILT',m['exe_sha256'],hex(m['phase_VA']),flush=True)

if __name__=='__main__':main()
