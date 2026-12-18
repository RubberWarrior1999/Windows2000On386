"""Install only the private consumer and DLLs on the one v67 working disk."""
import hashlib,json
from pathlib import Path
from v67_common import *
from qualify_reference_v67 import qualify
from recover_windows_v57x import FAT16,install
from audit_fat_ownership_v66 import audit
from portable_arithmetic_proofs_v56 import dependency

def main():
    assert (OUT/'working-slot.json').exists();admit(16<<20);out=OUT/'msvcrt';build=json.loads((out/'build.json').read_text());assert sha(WORK/'disk.img')==REFERENCE_SHA
    fs=FAT16(WORK/'disk.img')
    try:
        before=audit(fs,hashes=True);startup=next(p for p in fs.files if p.endswith('/B43PROBE.EXE'));versions={p:dict(bytes=e['size'],SHA256=hashlib.sha256(fs.content(p)).hexdigest()) for p,e in fs.files.items() if p.endswith('/MSVCRT.DLL')}
        for source in [build['executable'],build['startup_payload']['path']]:
            for d in dependency('pefile').PE(source).DIRECTORY_ENTRY_IMPORT:
                exports={e.name for e in dependency('pefile').PE(data=fs.content('/WINNT.1/SYSTEM32/'+d.dll.decode())).DIRECTORY_ENTRY_EXPORT.symbols if e.name};assert all(i.name in exports for i in d.imports)
    finally:fs.close()
    files=[dict(path=startup,source=build['startup_payload']['path'],SHA256=build['startup_payload']['SHA256'])]+build['extra_files'];changes=[]
    for row in files:
        src=Path(row['source']);assert sha(src)==row['SHA256'];changes.append(install(WORK/'disk.img',row['path'],src.read_bytes()))
    fs=FAT16(WORK/'disk.img')
    try:
        after=audit(fs,hashes=True);expected=dict(before['logical_file_SHA256']);expected.update({r['path']:r['SHA256'] for r in files});assert expected==after['logical_file_SHA256']
    finally:fs.close()
    gate=qualify(WORK/'disk.img');assert gate['status']=='PASS_REFERENCE_GATES';(out/'activation-gate.json').write_text(json.dumps(gate,indent=2))
    build.update(startup=startup,expected_disk_SHA256=sha(WORK/'disk.img'));(out/'active-build.json').write_text(json.dumps(build,indent=2));(out/'activation.json').write_text(json.dumps(dict(changes=changes,all_other_logical_files_unchanged=True,system_MSVCRT_versions=versions,no_system_DLL_replacement=True,no_dirty_flags_cleared=True,source_reference_unchanged=True),indent=2));sample('private MSVCRT consumer activated',True);print('V67_PRIVATE_MSVCRT_ACTIVATED',flush=True)

if __name__=='__main__':main()
