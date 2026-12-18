"""Private /KERNEL boot option, reusing low clusters without a duplicate kernel."""
import hashlib,json,sys
from perf_storage_v59 import R,sha
from storage_budget_v66 import OUT,admit
from reset_private_slot_v66 import SLOT
from cleanup_media_perf_v62 import KEEP_SHA
from recover_windows_v57x import FAT16,install


def main(revision=2):
    assert revision in (2,4)
    admit(4<<20,'small');journal=OUT/('private-named-kernel.json' if revision==2 else f'private-named-kernel-{revision:02d}.json');assert not journal.exists()
    assert json.loads((OUT/f'private-slot-reset-{revision:02d}.json').read_text())['target_SHA256']==KEEP_SHA==sha(SLOT/'disk.img')
    path=SLOT/'disk.img';fs=FAT16(path);old='/WINNT.1/SYSTEM32/NTOSKRNL.EXE';new='/WINNT.1/SYSTEM32/V66KRNL.EXE'
    try:
        assert new not in fs.files;raw=fs.content(old);entry=fs.files[old];clusters=fs.clusters(entry['cluster']);ini=fs.content('/BOOT.INI')
        assert b'/KERNEL' not in ini.upper() and b'KERNEL' in fs.content('/NTLDR')
        locations=[(fs.dataat+(c-2)*fs.spc*fs.bps)//512 for c in clusters]
        assert max(locations)+fs.spc<=1024*16*63
        entry_offset=entry['dir_offset'];before_record=fs.read(entry_offset,32)
    finally:fs.close()
    with path.open('r+b') as stream:stream.seek(entry_offset);assert stream.write(b'V66KRNL EXE')==11
    modified=ini.replace(b'/SOS',b'/SOS /KERNEL=V66KRNL.EXE');assert modified!=ini
    change=install(path,'/BOOT.INI',modified);fs=FAT16(path)
    try:
        assert old not in fs.files and fs.content(new)==raw and fs.clusters(fs.files[new]['cluster'])==clusters
        assert fs.content('/BOOT.INI')==modified
        after_record=fs.read(fs.files[new]['dir_offset'],32);assert before_record[11:]==after_record[11:]
    finally:fs.close()
    record=dict(status='PRIVATE_NAMED_KERNEL_PREPARED_BOOT_PENDING',disk=str(path),kernel_path=new,
        kernel_SHA256=hashlib.sha256(raw).hexdigest(),same_kernel_bytes_and_clusters=True,new_kernel_binary_copy=False,
        first_LBA=min(locations),last_LBA=max(locations)+128-1,legacy_CHS_LBA_limit=1024*16*63,
        boot_ini_before=ini.decode(),boot_ini_after=modified.decode(),boot_ini_change=change,
        default_NTOS_name_renamed_only_in_disposable_private_slot=True,
        global_file_protection_disabled=False,reference_checkpoint_modified=False,
        justification='Previous exact kernel moved above the legacy CHS addressable range; test selective alternate kernel boot, not a claim of proven writer identity',
        documentation='https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/switch-options-for-boot-files')
    journal.write_text(json.dumps(record,indent=2));print(record['status'],record['kernel_SHA256'],flush=True)


if __name__=='__main__':main(int(sys.argv[1]) if len(sys.argv)>1 else 2)
