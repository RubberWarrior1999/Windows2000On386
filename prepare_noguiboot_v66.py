"""Single-variable boot option trial on archived private evidence, not a kernel edit."""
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
    admit(16<<20,'small');journal=OUT/'private-noguiboot.json';assert not journal.exists()
    manifest=STORE/'v66-io-persistence-r5-boot-animation-disk-CAS.json'
    assert sha(SLOT/'disk.img')==verify_manifest(manifest)
    fs=FAT16(SLOT/'disk.img')
    try:
        before=audit(fs,hashes=True);ini=fs.content('/BOOT.INI')
        assert not before['crosslinked_clusters'] and not before['short_chains'] and before['FAT_copies_equal']
    finally:fs.close()
    assert b'/NOGUIBOOT' not in ini.upper() and b'/HAL=V66HAL.DLL' in ini
    modified=ini.replace(b'/HAL=V66HAL.DLL',b'/HAL=V66HAL.DLL /NOGUIBOOT')
    install(SLOT/'disk.img','/BOOT.INI',modified)
    fs=FAT16(SLOT/'disk.img')
    try:
        after=audit(fs,hashes=True);expected=dict(before['logical_file_SHA256'])
        expected['/BOOT.INI']=hashlib.sha256(modified).hexdigest();assert expected==after['logical_file_SHA256']
        assert not after['crosslinked_clusters'] and not after['short_chains'] and after['FAT_copies_equal']
        assert fs.content('/BOOT.INI')==modified
        clusters=fs.clusters(fs.files['/BOOT.INI']['cluster'])
        assert (fs.dataat+(max(clusters)-2)*fs.spc*fs.bps)//512+fs.spc<1024*16*63
    finally:fs.close()
    journal.write_text(json.dumps(dict(status='NOGUIBOOT_SINGLE_OPTION_TRIAL_PENDING',source_manifest=str(manifest),
        before_boot_ini=ini.decode(),after_boot_ini=modified.decode(),after_disk_SHA256=sha(SLOT/'disk.img'),
        all_other_logical_file_SHA256_equal=True,all48_data_files_unchanged=True,kernel_HAL_driver_code_changed=False,
        native_source_support='Exact NTOSKRNL string NOGUIBOOT at RVA148332 and rooted Phase1Initialization conditional call to InbvEnableBootDriver',
        hypothesis='Periodic boot bitmap callback may starve the initial thread on Am386; trial must establish actual boot, not assume causality'),indent=2))
    out=OUT/'io-persistence-r6';out.mkdir(exist_ok=False)
    prior=json.loads((OUT/'io-persistence-r5/build.json').read_text());old=R/'guest_persistence_v66_r5.c';assert sha(old)==prior['source_sha256']
    text=old.read_text().replace('B66RB5.BIN','B66RB6.BIN').replace('0x66c1ea05','0x66c1ea06')
    source=R/'guest_persistence_v66_r6.c';assert not source.exists();source.write_text(text)
    result=build(source,out/'probe.exe',['-lkernel32','-ladvapi32','-luser32']);cc=Path(result['arguments'][0])
    raw=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),'--defined-only',str(out/'probe.exe')],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout
    names={line.split()[-1]:int(line.split()[0],16) for line in raw.splitlines() if len(line.split())==3};p=dependency('pefile').PE(str(out/'probe.exe'))
    for key in ['fields','included_source_SHA256','header_SHA256','checkpoint_sleep_guest_ms','system_DLLs_modified','production_promoted','final_native_shutdown_required','ordered_events','imports']:result[key]=prior[key]
    result.update(phase_VA=names['_v66_phase'],rows_VA=names['_v66_rows'],ready_PC=names['_v66_checkpoint_ready'],
        ready_bytes=p.get_data(names['_v66_checkpoint_ready']-p.OPTIONAL_HEADER.ImageBase,32).hex(),existing48files_rewritten=False,
        predecessor_source_SHA256=prior['source_sha256'],new_marker_only='/B66RB6.BIN',single_boot_option_change='/NOGUIBOOT')
    (out/'build.json').write_text(json.dumps(result,indent=2));print('NOGUIBOOT_DURABILITY_TRIAL_PREPARED',result['exe_sha256'],flush=True)


if __name__=='__main__':main()
