"""Restore animation on the conserved repaired slot, with a complete change journal."""
import hashlib,json,subprocess
from pathlib import Path
from perf_storage_v59 import R,OUT as STORE,sha,verify_manifest
from storage_budget_v66 import OUT,admit
from reset_private_slot_v66 import SLOT
from recover_windows_v57x import FAT16,install
from audit_fat_ownership_v66 import audit
from build_checkpoint_probes_v58 import build
from portable_arithmetic_proofs_v56 import dependency

def main():
    admit(48<<20,'small');out=OUT/'original-boot';out.mkdir(exist_ok=False)
    assert sha(SLOT/'disk.img')==verify_manifest(STORE/'v66-io-r7-cold-bounded-disk-CAS.json')
    result=build(R/'guest_original_boot_v66.c',out/'probe.exe',['-lkernel32','-ladvapi32','-lgdi32','-luser32'])
    cc=Path(result['arguments'][0]);raw=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),'--defined-only',result['executable']],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout
    names={x.split()[-1]:int(x.split()[0],16) for x in raw.splitlines() if len(x.split())==3}
    result.update(phase_VA=names['_v66_phase'],rows_VA=names['_v66_rows'],baseline_VA=names['_v66_baseline'],maintenance_VA=names['_v66_maintenance'],included_source_SHA256=sha(R/'guest_storage_integrity_v66.c'),maintenance_header_SHA256=sha(R/'native_boot_check_v66.h'))
    fs=FAT16(SLOT/'disk.img')
    try:
        before=audit(fs,hashes=True);ini=fs.content('/BOOT.INI');startup=next(p for p in fs.files if p.endswith('/B43PROBE.EXE'))
        cores={p:hashlib.sha256(fs.content(p)).hexdigest() for p in ['/WINNT.1/SYSTEM32/V66KRNL.EXE','/WINNT.1/SYSTEM32/V66HAL.DLL','/WINNT.1/SYSTEM32/KERNEL32.DLL']}
        assert not before['crosslinked_clusters'] and not before['short_chains']
        for d in dependency('pefile').PE(result['executable']).DIRECTORY_ENTRY_IMPORT:
            exports={e.name for e in dependency('pefile').PE(data=fs.content('/WINNT.1/SYSTEM32/'+d.dll.decode())).DIRECTORY_ENTRY_EXPORT.symbols if e.name}
            assert all(i.name in exports for i in d.imports)
    finally:fs.close()
    modified=ini.replace(b' /NOGUIBOOT',b'');assert modified!=ini and b'NOGUIBOOT' not in modified.upper()
    changes=[install(SLOT/'disk.img','/BOOT.INI',modified),install(SLOT/'disk.img',startup,Path(result['executable']).read_bytes())]
    fs=FAT16(SLOT/'disk.img')
    try:
        after=audit(fs,hashes=True);expected=dict(before['logical_file_SHA256']);expected['/BOOT.INI']=hashlib.sha256(modified).hexdigest();expected[startup]=result['exe_sha256'];assert expected==after['logical_file_SHA256']
        assert not after['crosslinked_clusters'] and not after['short_chains'] and after['FAT_copies_equal']
    finally:fs.close()
    result.update(startup=startup,system_DLLs_modified=False,existing48files_rewritten=False)
    (out/'build.json').write_text(json.dumps(result,indent=2))
    journal=dict(status='ANIMATION_RESTORED_TEST_PENDING',before_boot_ini=ini.decode(),after_boot_ini=modified.decode(),changes=changes,core_hashes=cores,all_other_logical_file_SHA256_equal=True,no_FAT_dirty_flags_cleared=True,private_slot=str(SLOT),full_RAW_copy_created=False)
    (out/'prepare.json').write_text(json.dumps(journal,indent=2));print(json.dumps(journal,indent=2),flush=True)

if __name__=='__main__':main()
