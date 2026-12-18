"""Move the exact private HAL below CHS and select it with standard /HAL."""
import hashlib,json,math,struct
from perf_storage_v59 import R,OUT as STORE,sha,verify_manifest
from storage_budget_v66 import OUT,admit
from reset_private_slot_v66 import SLOT
from recover_windows_v57x import FAT16,install
from audit_fat_ownership_v66 import audit


def main():
    admit(16<<20,'small');journal=OUT/'private-named-hal.json';assert not journal.exists()
    path=SLOT/'disk.img';manifest=STORE/'v66-io-reboot-hal-high-disk-CAS.json';assert sha(path)==verify_manifest(manifest)
    fs=FAT16(path);before=audit(fs,hashes=True);assert not before['crosslinked_clusters'] and not before['short_chains'] and before['FAT_copies_equal']
    old='/WINNT.1/SYSTEM32/HAL.DLL';new='/WINNT.1/SYSTEM32/V66HAL.DLL';assert new not in fs.files
    raw=fs.content(old);entry=fs.files[old];old_chain=fs.clusters(entry['cluster']);ini=fs.content('/BOOT.INI');cb=fs.spc*fs.bps
    assert hashlib.sha256(raw).hexdigest()=='7c040e3792dbbbccab173e845da9a86bb8e753f2de07f007efba625a18be0d1a'
    limit=(1024*16*63*512-fs.dataat)//cb;needed=math.ceil(len(raw)/cb)
    free=[c for c in range(2,limit+1) if struct.unpack_from('<H',fs.fat,c*2)[0]==0][:needed];assert len(free)==needed
    fat=bytearray(fs.fat);patches=[]
    for c in old_chain:struct.pack_into('<H',fat,c*2,0)
    for n,c in enumerate(free):
        struct.pack_into('<H',fat,c*2,free[n+1] if n+1<len(free) else 0xffff)
        patches.append((fs.dataat+(c-2)*cb,raw[n*cb:(n+1)*cb].ljust(cb,b'\0')))
    patches.extend([(entry['dir_offset'],b'V66HAL  DLL'),(entry['dir_offset']+26,struct.pack('<H',free[0]))])
    for index in range(fs.nf):
        for c in old_chain+free:patches.append((fs.base+(fs.res+index*fs.spf)*fs.bps+c*2,bytes(fat[c*2:c*2+2])))
    fs.close();assert b'/HAL=' not in ini.upper()
    with path.open('r+b') as f:
        for at,data in patches:f.seek(at);assert f.write(data)==len(data)
        f.flush();__import__('os').fsync(f.fileno())
    modified=ini.replace(b'/KERNEL=V66KRNL.EXE',b'/KERNEL=V66KRNL.EXE /HAL=V66HAL.DLL');assert modified!=ini
    install(path,'/BOOT.INI',modified);fs=FAT16(path)
    try:
        after=audit(fs,hashes=True);assert not after['crosslinked_clusters'] and not after['short_chains'] and after['FAT_copies_equal']
        expected=dict(before['logical_file_SHA256']);expected[new]=expected.pop(old);expected['/BOOT.INI']=hashlib.sha256(modified).hexdigest()
        assert expected==after['logical_file_SHA256'];assert fs.content(new)==raw and fs.clusters(fs.files[new]['cluster'])==free
        last=(fs.dataat+(max(free)-2)*cb)//512+fs.spc-1;assert last<1024*16*63
    finally:fs.close()
    record=dict(status='SAME_HAL_RELOCATED_AND_NAMED_BOOT_PENDING',before_manifest=str(manifest),after_disk_SHA256=sha(path),
        HAL_path=new,HAL_SHA256=hashlib.sha256(raw).hexdigest(),old_clusters=old_chain,new_clusters=free,last_LBA=last,
        no_test_data_file_rewritten=True,all_other_logical_file_SHA256_equal=True,files_checked=after['files'],
        kernel_and_HAL_code_changed=False,global_integrity_mechanisms_disabled=False,boot_ini_after=modified.decode(),
        documentation='https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/switch-options-for-boot-files')
    journal.write_text(json.dumps(record,indent=2));print(record['status'],record['HAL_SHA256'],flush=True)


if __name__=='__main__':main()
