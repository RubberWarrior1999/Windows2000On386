"""Twelve journalled bytes on WORK only; preserve protected RAW and failed CAS."""
import ctypes as C
from ctypes import wintypes as W
import hashlib,json,msvcrt,os,struct
from v67_common import *
from recover_windows_v57x import FAT16
from audit_fat_ownership_v66 import audit
from qualify_reference_v67 import qualify

def main():
    case=OUT/'original-boot/run06';archive=json.loads((OUT/'slot-archives/v67-native-confirmation-win32k-length-recurrence.json').read_text())
    assert archive['roundtrip_verified'] and sha(WORK/'disk.img')==archive['disk_SHA256']
    assert WORK.resolve()!=BASE.resolve();admit(16<<20)
    fs=FAT16(WORK/'disk.img');path='/WINNT.1/SYSTEM32/WIN32K.SYS';good=1650448
    try:
        before=audit(fs,hashes=True);assert before['FAT_copies_equal'] and not before['crosslinked_clusters'] and not before['orphan_allocated_clusters']
        entry=fs.files[path];chain=fs.clusters(entry['cluster']);raw=fs.content(path);unit=fs.bps*fs.spc;needed=(good+unit-1)//unit
        assert entry['size']==1769472 and unit==65536 and needed==26 and len(chain)==27 and chain[-2:]==[14966,16187]
        assert hashlib.sha256(raw[:good]).hexdigest()=='414cc2568ba7f11fa58490060c947477f44d6218e6c52e01deea1bbe8a364a92' and not raw[good:].strip(b'\0')
        boot=fs.read(fs.base,512);fats=boot[16];assert fats==2
        edits=[dict(offset=entry['dir_offset']+28,old=struct.pack('<I',entry['size']).hex(),new=struct.pack('<I',good).hex(),purpose='Restore the original logical EOF')]
        for copy in range(fats):
            start=fs.base+(fs.res+copy*fs.spf)*fs.bps
            for cluster,value,purpose in [(chain[needed-1],0xffff,'End the original26-cluster chain'),(chain[needed],0,'Release the unique all-zero surplus cluster')]:
                at=start+cluster*2;old=fs.read(at,2);expected=chain[needed] if cluster==chain[needed-1] else 0xffff
                assert struct.unpack('<H',old)[0]==expected
                edits.append(dict(offset=at,old=old.hex(),new=struct.pack('<H',value).hex(),purpose=purpose,FAT_copy=copy))
    finally:fs.close()
    journal=dict(status='PREPARED',source_archive=archive,disk_before_SHA256=archive['disk_SHA256'],path=path,edits=edits,changed_bytes=sum(len(bytes.fromhex(e['new'])) for e in edits),released_clusters=[16187],released_cluster_data_all_zero=True,protected_reference_unchanged=True,additional_RAW_created=False)
    jp=case/'WIN32K-overlong-chain-repair.json';assert not jp.exists();jp.write_text(json.dumps(journal,indent=2))
    k=C.WinDLL('kernel32',use_last_error=True);k.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE];k.CreateFileW.restype=W.HANDLE
    handle=k.CreateFileW(str(WORK/'disk.img'),0xc0000000,0,None,3,0,None);assert handle not in [None,C.c_void_p(-1).value],'Do not modify an active image'
    fd=msvcrt.open_osfhandle(handle,os.O_RDWR|os.O_BINARY)
    with os.fdopen(fd,'r+b') as f:
        for e in edits:f.seek(e['offset']);assert f.read(len(bytes.fromhex(e['old']))).hex()==e['old']
        for e in edits:f.seek(e['offset']);f.write(bytes.fromhex(e['new']))
        f.flush();os.fsync(f.fileno())
    fs=FAT16(WORK/'disk.img')
    try:
        after=audit(fs,hashes=True);expected=dict(before['logical_file_SHA256']);expected[path]=hashlib.sha256(raw[:good]).hexdigest();assert expected==after['logical_file_SHA256'];assert fs.clusters(fs.files[path]['cluster'])==chain[:needed]
    finally:fs.close()
    gate=qualify(WORK/'disk.img',require_clean=False);assert gate['status']=='PASS_REFERENCE_GATES'
    journal.update(status='APPLIED_AND_VERIFIED',disk_after_SHA256=sha(WORK/'disk.img'),all_other_logical_files_unchanged=True,reference_gates=gate)
    jp.write_text(json.dumps(journal,indent=2))
    buildpath=OUT/'native-confirmation/active-build.json';build=json.loads(buildpath.read_text());(OUT/'native-confirmation/active-build-run06.json').write_text(json.dumps(build,indent=2));build.update(expected_disk_SHA256=journal['disk_after_SHA256'],allocation_repair_journal=str(jp),preserved_parent_archive=str(OUT/'slot-archives/v67-native-confirmation-win32k-length-recurrence.json'))
    buildpath.write_text(json.dumps(build,indent=2))
    reference=qualify(BASE/'disk.img',expected_sha=REFERENCE_SHA);(OUT/'reference-allocation-regression-gate.json').write_text(json.dumps(reference,indent=2));assert reference['disk_SHA256']==REFERENCE_SHA and reference['gates']['core_identity'] and not reference['gates']['core_chains_match_file_sizes']
    print('WIN32K_PRIVATE_CHAIN_REPAIR_VERIFIED',journal['changed_bytes'],'bytes; protected reference unchanged',flush=True)

if __name__=='__main__':main()
