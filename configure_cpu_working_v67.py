"""Use the archived board/CMOS and replace only the existing low-LBA custom kernel."""
import hashlib,json,re,sys
from v67_common import *
from run_contracts_perf_v65_r2 import PROFILES
from recover_windows_v57x import FAT16,install
from audit_fat_ownership_v66 import audit
from qualify_reference_v67 import qualify

def main(profile):
    assert profile in ['dx2','dx4','am5x86-133','am5x86-160']
    folder=OUT/('cpu-'+profile);build=json.loads((folder/'active-build.json').read_text());assert sha(WORK/'disk.img')==build['expected_disk_SHA256'];admit(32<<20)
    fs=FAT16(WORK/'disk.img');path='/WINNT.1/SYSTEM32/V66KRNL.EXE'
    try:
        before=audit(fs,hashes=True);chain=fs.clusters(fs.files[path]['cluster']);kernel=fs.content('/WINNT.1/SYSTEM32/NTOSKRNL.EXE');assert hashlib.sha256(kernel).hexdigest()==build['component_overrides']['V66KRNL.EXE']
    finally:fs.close()
    change=install(WORK/'disk.img',path,kernel);assert change['new_clusters']==0
    fs=FAT16(WORK/'disk.img')
    try:
        after=audit(fs,hashes=True);expected=dict(before['logical_file_SHA256']);expected[path]=hashlib.sha256(kernel).hexdigest();assert expected==after['logical_file_SHA256'];assert chain==fs.clusters(fs.files[path]['cluster'])
    finally:fs.close()
    source=STORE/'windows/v65r2-consumer-b7/vm';cfg=(source/'86box.cfg').read_text();source_cfg_sha=sha(source/'86box.cfg');machine,family,hz,multi,fpu=PROFILES[profile]
    for key,value in dict(machine=machine,cpu_family=family,cpu_speed=hz,cpu_multi=multi,fpu_type=fpu,mem_size=131072).items():cfg,n=re.subn(r'^'+key+r'\s*=.*$',key+' = '+str(value),cfg,flags=re.M);assert n==1
    assert 'time_sync = disabled' in cfg and 'hdc_1 = none' in cfg and 'cpu_use_dynarec = 0' in cfg and 'hdd_01_fn = disk.img' in cfg and 'hdd_01_parameters = 63, 16, 4390, 0, ide' in cfg and '.iso' not in cfg.lower()
    nv=source/'nvr/486sp3g.nvr';digest=json.loads((R/'reports/performance-v66/CMOS/repair-receipt.json').read_text())['source_SHA256'];assert sha(nv)==digest;data=nv.read_bytes();assert len(data)==128
    for entry in json.loads((R/'reports/performance-v66/CMOS/checksum-table.json').read_text())['entries']:
        lo,hi,dest=(entry[k] for k in ['start','end','destination']);assert sum(data[lo:hi+1])&65535==int.from_bytes(data[dest:dest+2],'big')
    (WORK/'86box.cfg').write_text(cfg);(WORK/'nvr/486sp3g.nvr').write_bytes(data)
    gate=qualify(WORK/'disk.img',component_overrides=build['component_overrides']);assert gate['status']=='PASS_REFERENCE_GATES';(folder/'profile-gate.json').write_text(json.dumps(gate,indent=2));build['expected_disk_SHA256']=sha(WORK/'disk.img');(folder/'active-build.json').write_text(json.dumps(build,indent=2))
    receipt=dict(profile=profile,source_config_SHA256=source_cfg_sha,config_SHA256=sha(WORK/'86box.cfg'),CMOS_source_SHA256=digest,CMOS_all_four_checksums_valid=True,time_sync='disabled, matching archived486 profile; Am386 local-time configuration unchanged',kernel=change,kernel_chain_unchanged=True,all_other_logical_files_unchanged=True,protected_reference_not_attached=True,no_new_RAW=True)
    (folder/'profile-configuration.json').write_text(json.dumps(receipt,indent=2));print('CPU_PRIVATE_SLOT_CONFIGURED',profile,flush=True)

if __name__=='__main__':main(sys.argv[1])
