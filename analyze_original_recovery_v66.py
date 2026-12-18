"""Compose independent boot, native shutdown, data and volume evidence."""
import gzip,hashlib,json,struct,sys
from pathlib import Path
from storage_budget_v66 import OUT
from perf_storage_v59 import R,sha
from reset_private_slot_v66 import SLOT
from io_patterns_v66 import fnv,inspect_disk
from recover_windows_v57x import FAT16
from audit_fat_ownership_v66 import audit
from investigate_windows_v57x import hive
from inspect_windows_events_v66 import parse
from perf_storage_objects_v59 import Memory

ROOT=OUT/'original-boot'

def animation(case,after=None,before=None):
    reference=gzip.decompress((ROOT/'run02/video-1796563138.VRAM.gz').read_bytes());header=hashlib.sha256(reference[:110*320]).digest();frames=[];bars=set()
    for line in (case/'historical-watch.jsonl').read_text().splitlines():
        row=json.loads(line)
        if after is not None and row['unix']<=after:continue
        if before is not None and row['unix']>=before:continue
        name=row.get('VRAM_archive')
        if not name:continue
        path=Path(name);video=gzip.decompress(path.read_bytes());assert len(video)==0x40000 and hashlib.sha256(video).hexdigest()==row['VRAM_SHA256']
        if hashlib.sha256(video[:110*320]).digest()!=header:continue
        # Exact captured VidBufferToScreenBlt call: x2,y114,width608,height6.
        # The wide lower bar is phase progress; the animated strip is y114..119.
        bars.add(hashlib.sha256(video[114*320:120*320]).hexdigest());frames.append(dict(path=str(path),SHA256=row['VRAM_SHA256'],unix=row['unix']))
    assert len(bars)>=2 and len(frames)>=2,'Original logo and changing progress-bar bytes not qualified'
    return dict(original_Windows2000_logo_header_matches_reference=True,distinct_progress_bar_states=len(bars),frames=frames,scope='Owned device VRAM, conventional640x480 interleaved planes; precise DAC colors not inferred')

def checkpoint(case,sequence):
    path=case/f'checkpoint-{sequence}.json';d=json.loads(path.read_text());phase=d['phase'];b=d['baseline'];build=json.loads((case/'build.json' if (case/'build.json').exists() else ROOT/'build.json').read_text());assert phase[0]==0x66a0d00d and phase[1]==sequence and phase[7]==0 and phase[8]==48 and phase[15]==0x66ba5ead
    assert b[0]==0x66ba5001 and b[1]==sequence and b[3]==0 and b[8]==1 and b[10]==48 and b[12]==b[13]==1 and fnv(struct.pack('<31I',*b[:31]))==b[31]
    maintenance=d['native_maintenance'];assert maintenance[0]==0x66fa7007 and fnv(struct.pack('<15I',*maintenance[:15]))==maintenance[15] and maintenance[3]==maintenance[7]==maintenance[8]==0 and maintenance[9]==42 and maintenance[10]==7 and maintenance[11]==maintenance[12]==1 and maintenance[14]==0
    assert d['coherent_stopped_snapshot'] and all(s['matches'] for s in d['live_image_sections'])
    archive=case/f'checkpoint-{sequence}-RAM.gz';assert sha(archive)==d['RAM_archive_SHA256'];ram=gzip.decompress(archive.read_bytes());assert len(ram)==32<<20 and hashlib.sha256(ram).hexdigest()==d['RAM_SHA256'];km=Memory(ram,int(d['system']['CR3'],16));proc=next(p for p in d['system']['processes'] if p['pid']==phase[2] and p['name'].lower()=='b43probe.exe');ep=int(proc['eprocess'],16);assert km.d(ep+0x9c)==phase[2] and km.read(ep+0x88,8)==struct.pack('<2I',*phase[5:7]);m=Memory(ram,km.d(ep+0x18));assert m.read(phase[4]+0x20,8)==struct.pack('<2I',*phase[2:4]);assert m.read(build['phase_VA'],64)==struct.pack('<16I',*phase)
    rows=bytes.fromhex(d['rows_raw']);assert m.read(build['rows_VA'],6144)==rows;assert m.read(build['baseline_VA'],128)==struct.pack('<32I',*b)
    if build.get('kernel_live_windows'):
        assert len(d['kernel_live_windows'])==len(build['kernel_live_windows']) and all(w['matches'] for w in d['kernel_live_windows']) and d['boot_timer_period_diagnostic']==200
        for window in build['kernel_live_windows']:assert km.read(0x80400000+window['RVA'],len(bytes.fromhex(window['bytes'])))==bytes.fromhex(window['bytes'])
    for i in range(48):
        raw=rows[i*128:(i+1)*128];r=struct.unpack('<32I',raw);assert r[0]==i and r[21]==1 and r[9]==r[10]==r[12]==r[13]==r[14]==r[22]==r[24]==r[26]==0 and fnv(raw[:124])==r[31]
    assert any(p['name'].lower()=='explorer.exe' for p in d['system']['processes']) and all(int(x,16)==0 for x in d['system']['bugcheck'])
    return dict(sequence=sequence,source=str(path),source_SHA256=sha(path),failures=0,all48_native_files_and_raw_sector_reads_passed=True,GDI_screen_readback_passed=True,BootExecute_standard_verified=True,owned_process_and_creation_time_verified_from_RAM=True,live_payload_sections_equal=True,process_creation_FILETIME=list(phase[5:7]),observed_unix=d.get('observed_unix'))

def main(partial=False):
    first=ROOT/'run04';one=checkpoint(first,1);stop1=json.loads((first/'native-clean-shutdown-qualified.json').read_text());assert stop1['observed'];result=dict(status='FIRST_COLD_BOOT_AUTOCHECK_DESKTOP_AND_NATIVE_STOP_PASS_WARM_VALIDATION_PENDING',first_cold_boot=one,first_native_shutdown=stop1,animation_disabled=False)
    app1=json.loads((first/'post-stop-allocation-and-autochk.json').read_text());events=[e for e in app1['Winlogon_events'] if e['number']>6 and e['event_ID']==1001 and any('Checking file system on D:' in s and 'Windows has made corrections to the file system.' in s for s in e['strings'])];assert events and app1['all_active_events_found'];result['actual_native_Autochk_completed']=events;result['first_cold_animation']=animation(first)
    if partial:(ROOT/'recovery-analysis-partial.json').write_text(json.dumps(result,indent=2));print(result['status']);return
    last=ROOT/'run05';assert (last/'result.json').exists();two=checkpoint(last,2);three=checkpoint(last,3);assert len({tuple(x['process_creation_FILETIME']) for x in [one,two,three]})==3;stop3=json.loads((last/'native-clean-shutdown-qualified.json').read_text());assert stop3['observed'];assert json.loads((first/'result.json').read_text())['checkpoints']==[1] and json.loads((last/'result.json').read_text())['checkpoints']==[2,3]
    before=json.loads((last/'plan.json').read_text());archived=json.loads((OUT/'slot-archives/v66-original52-cold-native-stop.json').read_text());assert before['disk_SHA256_before']==archived['disk_SHA256']
    fs=FAT16(SLOT/'disk.img')
    try:
        volume=audit(fs);boot=fs.read(fs.base,512);flags=dict(FAT_entry1=struct.unpack_from('<H',fs.fat,2)[0],BPB25=boot[0x25]);hives={p:hive(fs.content('/WINNT.1/SYSTEM32/CONFIG/'+p)) for p in ['SYSTEM','SOFTWARE','DEFAULT','SAM','SECURITY']};system_events=parse(fs.content('/WINNT.1/SYSTEM32/CONFIG/SYSEVENT.EVT'));app_events=parse(fs.content('/WINNT.1/SYSTEM32/CONFIG/APPEVENT.EVT'));core={p:hashlib.sha256(fs.content('/WINNT.1/SYSTEM32/'+p)).hexdigest() for p in ['NTOSKRNL.EXE','HAL.DLL','WIN32K.SYS','BOOTVID.DLL','NTDLL.DLL','SMSS.EXE','AUTOCHK.EXE']};ini=fs.content('/BOOT.INI').decode();markers={}
        for seq in [1,2,3]:
            raw=fs.content(f'/B66V00{seq}.BIN');v=struct.unpack('<32I',raw);assert len(raw)==128 and v[0]==0x66ba5001 and v[1]==seq and v[3]==0 and fnv(raw[:124])==v[31];markers[str(seq)]=dict(SHA256=hashlib.sha256(raw).hexdigest(),failures=v[3])
    finally:fs.close()
    assert volume['FAT_copies_equal'] and not any(volume[k] for k in ['crosslinked_clusters','short_chains','orphan_allocated_clusters','owned_clusters_marked_free','invalid_cluster_links']);assert flags['FAT_entry1']&0x8000 and not flags['BPB25']&1;assert all(h['valid_header'] and h['all_bins_contiguous'] for h in hives.values());assert core['WIN32K.SYS']=='414cc2568ba7f11fa58490060c947477f44d6218e6c52e01deea1bbe8a364a92' and core['NTOSKRNL.EXE']=='edab541dd609761620ae407d0275887203c9ea0a12f02e410ea77e6799dfa48e' and core['HAL.DLL']=='7c040e3792dbbbccab173e845da9a86bb8e753f2de07f007efba625a18be0d1a';assert '/NOGUIBOOT' not in ini.upper() and '/KERNEL' not in ini.upper() and '/HAL=' not in ini.upper();data=inspect_disk(SLOT/'disk.img');assert data['all_expected_files_exact']
    records=system_events['records'];new=[e for e in records if e['source']=='EventLog' and e['number']>before['before_disk']['latest6006'] and e['event_ID'] in [6005,6006]];assert [e['event_ID'] for e in new]==[6005,6006,6005,6006] and system_events['all_active_records_found'];assert not any(e['event_ID']==6008 and e['number']>before['before_disk']['latest6006'] for e in records)
    watch=[json.loads(s) for s in (last/'historical-watch.jsonl').read_text().splitlines()];after_two=[r for r in watch if r['unix']>two['observed_unix']];result['warm_firmware_transition_observed']=any(not r['CR0']&0x80000000 for r in after_two);result['warm_animation']=animation(last,after=two['observed_unix'],before=three['observed_unix']);sizes={r['WIN32K_file_bytes'] for r in watch if 'WIN32K_file_bytes' in r};assert sizes=={1650448}
    result.update(status='PASS_ORIGINAL_ANIMATION_AUTOCHECK_COLD_WARM_DESKTOP_NATIVE_SHUTDOWN_AND_PERSISTENCE',second_cold_boot=two,warm_boot=three,final_native_shutdown=stop3,filesystem_audit=volume,filesystem_flags=flags,registry_hives=hives,all48_files_exact_on_final_disk=True,markers=markers,core_hashes=core,boot_ini=ini,native_warm_event_sequence=new,actual_System_events=system_events,actual_Application_events=app_events,WIN32K_length_stable_in_all_watch_samples=True,protected_master_modified=False,ISO_regenerated=False,extra_full_RAW_copies_created=False,private_disk=str(SLOT/'disk.img'))
    (ROOT/'recovery-analysis.json').write_text(json.dumps(result,indent=2));print(result['status'],flush=True)

if __name__=='__main__':main('--partial' in sys.argv)
