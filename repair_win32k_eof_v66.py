"""Recover exact known-good file length; preserve all data and allocation bytes."""
import hashlib,json,struct
from perf_storage_v59 import sha
from storage_budget_v66 import OUT
from cleanup_media_perf_v62 import KEEP
from reset_private_slot_v66 import SLOT
from recover_windows_v57x import FAT16
from audit_fat_ownership_v66 import audit
from portable_arithmetic_proofs_v56 import dependency

def main():
 journal=OUT/'original-boot/win32k-length-repair.json';assert not journal.exists();archive=json.loads((OUT/'slot-archives/v66-original52-native-crash.json').read_text());assert archive['roundtrip_verified'] and sha(SLOT/'disk.img')==archive['disk_SHA256'];name='/WINNT.1/SYSTEM32/WIN32K.SYS'
 source=FAT16(KEEP)
 try:correct=source.content(name)
 finally:source.close()
 assert hashlib.sha256(correct).hexdigest()=='414cc2568ba7f11fa58490060c947477f44d6218e6c52e01deea1bbe8a364a92';p=dependency('pefile').PE(data=correct);assert p.verify_checksum()
 f=FAT16(SLOT/'disk.img')
 try:
  raw=f.content(name);entry=f.files[name];offset=entry['dir_offset'];before=f.read(offset,32);chain=f.clusters(entry['cluster']);fat_before=hashlib.sha256(f.fat).hexdigest();boot=f.read(f.base,512);before_audit=audit(f)
  assert raw[:len(correct)]==correct and len(raw)>len(correct);tail=raw[len(correct):];assert not any(tail),'Unexpected nonzero tail: preserve and investigate before truncation';assert not before_audit['crosslinked_clusters'] and not before_audit['short_chains'] and before_audit['FAT_copies_equal']
 finally:f.close()
 with (SLOT/'disk.img').open('r+b') as disk:
  disk.seek(offset);assert disk.read(32)==before;disk.seek(offset+28);assert disk.write(struct.pack('<I',len(correct)))==4;disk.flush()
 f=FAT16(SLOT/'disk.img')
 try:
  after=f.read(offset,32);assert before[:28]==after[:28] and struct.unpack_from('<I',after,28)[0]==len(correct);assert f.content(name)==correct and f.clusters(f.files[name]['cluster'])==chain and hashlib.sha256(f.fat).hexdigest()==fat_before and f.read(f.base,512)==boot;after_audit=audit(f);assert not after_audit['crosslinked_clusters'] and not after_audit['short_chains'] and after_audit['FAT_copies_equal']
 finally:f.close()
 result=dict(status='EXACT_WIN32K_RESTORED_BY_EOF_METADATA_ONLY_TEST_PENDING',source_archive=archive['label'],path=name,before_bytes=len(raw),after_bytes=len(correct),before_SHA256=hashlib.sha256(raw).hexdigest(),after_SHA256=hashlib.sha256(correct).hexdigest(),checksum_valid_after=True,zero_tail_bytes=len(tail),zero_tail_SHA256=hashlib.sha256(tail).hexdigest(),directory_offset=offset,directory_record_before=before.hex(),directory_record_after=after.hex(),only_written_offsets=list(range(offset+28,offset+32)),all_data_clusters_and_FAT_bytes_unchanged=True,dirty_flags_unchanged=True,Autochk_not_disabled=True,file_protection_not_disabled=True,full_RAW_copy_created=False)
 journal.write_text(json.dumps(result,indent=2));print(json.dumps(result,indent=2),flush=True)

if __name__=='__main__':main()
