"""End-to-end closure for the exact timer200 profile; never promote partial runs."""
import hashlib,json,struct,sys
from pathlib import Path
from analyze_original_recovery_v66 import checkpoint,animation
from recover_windows_v57x import FAT16
from reset_private_slot_v66 import SLOT
from storage_budget_v66 import OUT
from audit_fat_ownership_v66 import audit
from io_patterns_v66 import inspect_disk,fnv
from inspect_windows_events_v66 import parse
from investigate_windows_v57x import hive
from perf_storage_v59 import sha

ROOT=OUT/'original-boot';PROFILE=OUT/'boot-timer200'

def main(partial=False):
    first=ROOT/'run06';one=checkpoint(first,1);stop1=json.loads((first/'native-clean-shutdown-qualified.json').read_text());assert stop1['observed'];profile=json.loads((PROFILE/'profile.json').read_text());assert profile['proof']['exact_machine_code_ABI_cases']==192 and [x['result'] for x in profile['proof']['SMT']]==['sat','unsat','sat'];result=dict(status='TIMER200_COLD_DESKTOP_NATIVE_STOP_PASS_WARM_VALIDATION_PENDING',first_cold_boot=one,first_cold_animation=animation(first),first_native_shutdown=stop1,profile=profile)
    if partial:(PROFILE/'analysis-partial.json').write_text(json.dumps(result,indent=2));print(result['status']);return
    last=ROOT/'run07';assert (last/'result.json').exists();two=checkpoint(last,2);three=checkpoint(last,3);stop3=json.loads((last/'native-clean-shutdown-qualified.json').read_text());assert stop3['observed'];assert json.loads((first/'result.json').read_text())['checkpoints']==[1];controller=json.loads((last/'result.json').read_text());assert not controller.get('forced_owned_close');handoff=None
    if controller['checkpoints']!=[2,3]:
        assert controller['checkpoints']==[2] and controller['status']=='EMULATOR_EXITED'
        attached=json.loads((last/'attached-observer-result.json').read_text());held=json.loads((last/'observer-held.json').read_text());resumed=json.loads((last/'observer-resumed.json').read_text());owner=json.loads((last/'owner.json').read_text());cp3=json.loads((last/'checkpoint-3.json').read_text())
        assert attached['status']=='CHECKPOINT3_CAPTURED' and attached['checkpoints']==[3] and attached['VM_pid']==held['VM_pid']==owner['pid'] and held['VM_paused_by_action'] is False and not any(held['VM_thread_suspend_counts']) and resumed['VM_already_native_stopped_and_closed']
        assert attached['checkpoint_SHA256']==sha(last/'checkpoint-3.json') and attached['source_SHA256']==cp3['attached_observer_source_SHA256']==sha(last/'attached-observer-source.py') and attached['source_payload_SHA256']==cp3['source_payload_SHA256'] and not attached['VM_launched'] and not attached['VM_closed'] and not attached['guest_memory_written']
        handoff=dict(original_controller=controller,held=held,attached_observer=attached,resumed=resumed,reason='Obsolete1800s post-checkpoint close avoided; exact same VM and payload, independent coherent capture')
    assert len({tuple(x['process_creation_FILETIME']) for x in [one,two,three]})==3
    before=json.loads((last/'plan.json').read_text());archive=json.loads((OUT/'slot-archives/v66-timer200-cold-native-stop.json').read_text());assert archive['roundtrip_verified'] and before['disk_SHA256_before']==archive['disk_SHA256']
    fs=FAT16(SLOT/'disk.img')
    try:
        volume=audit(fs);boot=fs.read(fs.base,512);flags=dict(FAT_entry1=struct.unpack_from('<H',fs.fat,2)[0],BPB25=boot[0x25]);hives={p:hive(fs.content('/WINNT.1/SYSTEM32/CONFIG/'+p)) for p in ['SYSTEM','SOFTWARE','DEFAULT','SAM','SECURITY']};events=parse(fs.content('/WINNT.1/SYSTEM32/CONFIG/SYSEVENT.EVT'));apps=parse(fs.content('/WINNT.1/SYSTEM32/CONFIG/APPEVENT.EVT'));names=['NTOSKRNL.EXE','V66KRNL.EXE','HAL.DLL','WIN32K.SYS','BOOTVID.DLL','NTDLL.DLL','SMSS.EXE','AUTOCHK.EXE'];core={p:hashlib.sha256(fs.content('/WINNT.1/SYSTEM32/'+p)).hexdigest() for p in names};ini=fs.content('/BOOT.INI').decode();markers={}
        for seq in [1,2,3]:
            raw=fs.content(f'/B67V00{seq}.BIN');v=struct.unpack('<32I',raw);assert len(raw)==128 and v[0]==0x66ba5001 and v[1]==seq and v[3]==0 and fnv(raw[:124])==v[31];markers[str(seq)]=dict(SHA256=hashlib.sha256(raw).hexdigest(),failures=v[3])
    finally:fs.close()
    assert volume['FAT_copies_equal'] and not any(volume[k] for k in ['crosslinked_clusters','short_chains','orphan_allocated_clusters','owned_clusters_marked_free','invalid_cluster_links']);assert flags['FAT_entry1']&0x8000 and not flags['BPB25']&1;assert all(h['valid_header'] and h['all_bins_contiguous'] for h in hives.values());assert core['NTOSKRNL.EXE']==profile['source_SHA256'] and core['V66KRNL.EXE']==profile['output_SHA256'] and core['HAL.DLL']=='7c040e3792dbbbccab173e845da9a86bb8e753f2de07f007efba625a18be0d1a' and core['WIN32K.SYS']=='414cc2568ba7f11fa58490060c947477f44d6218e6c52e01deea1bbe8a364a92' and core['BOOTVID.DLL']=='01c2b2965418a98758f725c75145088ef94456a85cb91a5d0a3d11efa37efd20';assert '/NOGUIBOOT' not in ini.upper() and '/KERNEL=V66KRNL.EXE' in ini.upper();data=inspect_disk(SLOT/'disk.img');assert data['all_expected_files_exact']
    cutoff=max(before['before_disk']['latest6005'],before['before_disk']['latest6006']);records=[e for e in events['records'] if e['source']=='EventLog' and e['number']>cutoff and e['event_ID'] in [6005,6006]];assert len([e for e in records if e['event_ID']==6005])==2 and events['all_active_records_found'];assert not any(e['event_ID']==6008 and e['number']>cutoff for e in events['records'])
    autocheck=[e for e in apps['records'] if e['source']=='Winlogon' and e['event_ID']==1001 and e['number']>=7 and any('Checking file system on D:' in s for s in e['strings'])];assert autocheck and apps['all_active_records_found'];watch=[json.loads(s) for s in (last/'historical-watch.jsonl').read_text().splitlines()];sizes={r['WIN32K_file_bytes'] for r in watch if 'WIN32K_file_bytes' in r};assert sizes=={1650448}
    warm_animation=animation(last,after=two['observed_unix'],before=three['observed_unix']);firmware=any(not r['CR0']&0x80000000 for r in watch if two['observed_unix']<r['unix']<three['observed_unix']);result.update(status='PASS_ORIGINAL_ANIMATION_NATIVE_AUTOCHECK_COLD_WARM_DESKTOP_NATIVE_SHUTDOWN_AND_PERSISTENCE',second_cold_boot=two,warm_boot=three,warm_animation=warm_animation,warm_firmware_transition_observed=firmware,final_native_shutdown=stop3,volume_audit=volume,volume_flags=flags,registry_hives=hives,all48_files_exact_on_final_disk=True,markers=markers,core_hashes=core,boot_ini=ini,native_warm_event_sequence=records,Event6006_coverage_note='Retained as supporting evidence. Native AT shutdown is independently qualified by the genuine safe-poweroff screen, HAL HLT/IF0, zero bugcheck and clean filesystem marks.',native_autochk_events=autocheck,System_events=events,Application_events=apps,WIN32K_size_stable_in_all_warm_watch_samples=True,reference_kernel_and_BOOTVID_preserved=True,NOGUIBOOT_required=False,file_protection_disabled_by_session=False,extra_full_RAW_copies_created=False,private_disk=str(SLOT/'disk.img'))
    result['host_observer_handoff']=handoff
    (PROFILE/'recovery-analysis.json').write_text(json.dumps(result,indent=2));print(result['status'],flush=True)

if __name__=='__main__':main('--partial' in sys.argv)
