"""Restore historical boot names/config on the same repaired private disk."""
import hashlib,json
from perf_storage_v59 import sha
from storage_budget_v66 import OUT
from reset_private_slot_v66 import SLOT
from cleanup_media_perf_v62 import KEEP
from recover_windows_v57x import FAT16,install
from audit_fat_ownership_v66 import audit

def main():
 out=OUT/'original-boot';journal=out/'original-paths-restoration.json';assert not journal.exists();archive=json.loads((OUT/'slot-archives/v66-original52-animation-wait.json').read_text());assert sha(SLOT/'disk.img')==archive['disk_SHA256']
 fs=FAT16(SLOT/'disk.img');names=['/WINNT.1/SYSTEM32/NTOSKRNL.EXE','/WINNT.1/SYSTEM32/V66KRNL.EXE','/WINNT.1/SYSTEM32/V66HAL.DLL']
 try:
  before=audit(fs,hashes=True);assert not before['crosslinked_clusters'] and not before['short_chains'];entries=[(fs.files[p]['dir_offset'],fs.read(fs.files[p]['dir_offset'],32)) for p in names];assert hashlib.sha256(fs.content(names[0])).digest()==hashlib.sha256(fs.content(names[1])).digest();ini=fs.content('/BOOT.INI');chains={p:fs.clusters(fs.files[p]['cluster']) for p in names}
  assert '/WINNT.1/SYSTEM32/HAL.DLL' not in fs.files
  for p in names[1:]:assert max((fs.dataat+(c-2)*fs.spc*fs.bps)//512+fs.spc for c in chains[p])<1024*16*63
 finally:fs.close()
 modified=ini.replace(b' /KERNEL=V66KRNL.EXE',b'').replace(b' /HAL=V66HAL.DLL',b'');assert modified!=ini and b'NOGUIBOOT' not in modified.upper()
 source=FAT16(KEEP)
 try:assert modified==source.content('/BOOT.INI')
 finally:source.close()
 with (SLOT/'disk.img').open('r+b') as f:
  for (offset,old),new in zip(entries,[entries[1][1][:11],entries[0][1][:11],b'HAL     DLL']):f.seek(offset);assert f.read(32)==old;f.seek(offset);assert f.write(new)==11
 change=install(SLOT/'disk.img','/BOOT.INI',modified)
 fs=FAT16(SLOT/'disk.img')
 try:
  after=audit(fs,hashes=True);expected=dict(before['logical_file_SHA256']);expected['/BOOT.INI']=hashlib.sha256(modified).hexdigest();expected['/WINNT.1/SYSTEM32/HAL.DLL']=expected.pop(names[2]);assert expected==after['logical_file_SHA256'];assert not after['crosslinked_clusters'] and not after['short_chains'] and after['FAT_copies_equal'];assert fs.clusters(fs.files[names[0]]['cluster'])==chains[names[1]] and fs.clusters(fs.files['/WINNT.1/SYSTEM32/HAL.DLL']['cluster'])==chains[names[2]]
 finally:fs.close()
 cfg=SLOT/'86box.cfg';nvr=SLOT/'nvr/asus386.nvr';cfg_before=cfg.read_bytes();nvr_before=nvr.read_bytes();cfg_after=(KEEP.parent/'86box.cfg').read_bytes();nvr_after=(KEEP.parent/'nvr/asus386.nvr').read_bytes();cfg.write_bytes(cfg_after);nvr.write_bytes(nvr_after)
 journal.write_text(json.dumps(dict(status='ORIGINAL_BOOT_NAMES_AND_SIDECARS_RESTORED_TEST_PENDING',source_archive=archive['label'],boot_ini_before=ini.decode(),boot_ini_after=modified.decode(),boot_ini_change=change,directory_records=[dict(offset=p,before=b.hex()) for p,b in entries],low_kernel_and_HAL_chains_retained=True,no_new_binary_copy=True,all_other_logical_file_SHA256_equal=True,Autochk_not_disabled=True,FAT_dirty_flags_not_changed=True,config_before=cfg_before.decode('utf-8-sig',errors='replace'),config_after=cfg_after.decode('utf-8-sig',errors='replace'),NVR_before_hex=nvr_before.hex(),NVR_after_hex=nvr_after.hex(),exact_protected_config_and_NVR_reused=True,disk_SHA256_after=sha(SLOT/'disk.img')),indent=2));print('ORIGINAL_BOOT_CONFIGURATION_RESTORED',flush=True)

if __name__=='__main__':main()
