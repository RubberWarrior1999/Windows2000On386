"""Reusable, read-only reference gate; reject the known WIN32K EOF regression."""
import hashlib,io,json,struct,sys
from pathlib import Path
from v67_common import OUT,BASE,REFERENCE_SHA,sha,R
from recover_windows_v57x import FAT16
from audit_fat_ownership_v66 import audit
from investigate_windows_v57x import hive
sys.path.insert(0,str(R/'reports/performance-v57/extension/infrastructure/hive-deps'))
from Registry import Registry

EXPECTED=json.loads((R/'reports/performance-v66/boot-timer200/recovery-analysis.json').read_text())['core_hashes']
EXPECTED_SIZE={'WIN32K.SYS':1650448}

def component(name,raw,expected_hash=None):
    return dict(bytes=len(raw),SHA256=hashlib.sha256(raw).hexdigest(),expected_SHA256=expected_hash or EXPECTED[name],valid=hashlib.sha256(raw).hexdigest()==(expected_hash or EXPECTED[name]) and (name not in EXPECTED_SIZE or len(raw)==EXPECTED_SIZE[name]))

def qualify(path,expected_sha=None,require_clean=True,component_overrides=None):
    component_overrides=component_overrides or {}
    assert set(component_overrides)<=set(EXPECTED)
    fs=FAT16(path)
    try:
        ownership=audit(fs);boot=fs.read(fs.base,512);flags=dict(FAT_entry1=struct.unpack_from('<H',fs.fat,2)[0],BPB25=boot[0x25]);hives={n:hive(fs.content('/WINNT.1/SYSTEM32/CONFIG/'+n)) for n in ['SYSTEM','SOFTWARE','DEFAULT','SAM','SECURITY']};cores={n:component(n,fs.content('/WINNT.1/SYSTEM32/'+n),component_overrides.get(n)) for n in EXPECTED};system=Registry.Registry(io.BytesIO(fs.content('/WINNT.1/SYSTEM32/CONFIG/SYSTEM')));current=system.open('Select').value('Current').value();v=system.open(f'ControlSet{current:03d}\\Control\\Session Manager').value('BootExecute');auto=dict(type=v.value_type(),value=v.value());software=Registry.Registry(io.BytesIO(fs.content('/WINNT.1/SYSTEM32/CONFIG/SOFTWARE')));sfc=software.open('Microsoft\\Windows NT\\CurrentVersion\\Winlogon').value('SFCDisable').value();ini=fs.content('/BOOT.INI').decode();raw=fs.content('/WINNT.1/SYSTEM32/WIN32K.SYS');regression=dict(historical_padded_length=1769472,correct_length=1650448,padded_variant_rejected=not component('WIN32K.SYS',raw.ljust(1769472,b'\0'))['valid'])
        allocations={}
        for name in EXPECTED:
            entry=fs.files['/WINNT.1/SYSTEM32/'+name];count=len(fs.clusters(entry['cluster']));unit=fs.bps*fs.spc;needed=(entry['size']+unit-1)//unit
            allocations[name]=dict(clusters=count,required_clusters=needed,cluster_bytes=unit,matches_EOF=count==needed)
    finally:fs.close()
    auto['raw_hex']=v.raw_data().hex()
    standard=('autocheck autochk *\0\0').encode('utf-16le');assert len(standard)==42
    gates=dict(FAT_copies_equal=ownership['FAT_copies_equal'],no_crosslinks=not ownership['crosslinked_clusters'],no_short_chains=not ownership['short_chains'],no_orphans=not ownership['orphan_allocated_clusters'],no_owned_free_clusters=not ownership['owned_clusters_marked_free'],no_invalid_links=not ownership['invalid_cluster_links'],hives_valid=all(h['valid_header'] and h['all_bins_contiguous'] for h in hives.values()),core_identity=all(item['valid'] for item in cores.values()),clean_volume=bool(flags['FAT_entry1']&0x8000 and not flags['BPB25']&1),native_Autochk=auto['type']==7 and auto['raw_hex']==standard.hex(),SFC_enabled=sfc==0,animation_enabled='/NOGUIBOOT' not in ini.upper(),WIN32K_regression_rejected=regression['padded_variant_rejected'])
    gates['core_chains_match_file_sizes']=all(a['matches_EOF'] for a in allocations.values())
    for name,row in cores.items():row['FAT_allocation']=allocations[name]
    checked={k:v for k,v in gates.items() if require_clean or k!='clean_volume'}
    digest=sha(path) if expected_sha else None
    if expected_sha:checked['exact_disk_identity']=digest==expected_sha
    return dict(status='PASS_REFERENCE_GATES' if all(checked.values()) else 'FAIL_REFERENCE_GATES',path=str(path),disk_SHA256=digest,gates=gates,ownership=ownership,hives=hives,components=cores,volume_flags=flags,BootExecute=auto,SFCDisable=sfc,boot_ini=ini,WIN32K_regression=regression,source_modified=False,require_clean=require_clean)

if __name__=='__main__':
    result=qualify(BASE/'disk.img',REFERENCE_SHA);(OUT/'reference-gate.json').write_text(json.dumps(result,indent=2));print(result['status'],flush=True);assert result['status']=='PASS_REFERENCE_GATES'
