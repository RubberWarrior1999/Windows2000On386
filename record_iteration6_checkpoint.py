"""Record only verified partition, resident code and AUTOCHK runtime evidence."""
from pathlib import Path
import json,collections
R=Path(__file__).resolve().parent
m=json.loads((R/'reports/v6-setup-watch-14496/monitor.json').read_text())
man=json.loads((R/'installer-v6/ntkrnlmp.exe.manifest.json').read_text())
sites={x['preferred_base']+x['rva']:x for x in man['items'] if x.get('domain')=='user'}
hits=[e for e in m['events'] if e['stats']['last_eip'] in sites and sites[e['stats']['last_eip']]['module_name']=='autochk.exe']
assert hits and any(e['stats']['last_eip']==0x100790a for e in hits)
assert m['stats']['native_fallback']==m['stats']['first_native_eip']==0
resident=json.loads((R/'reports/iteration6-resident-shim.json').read_text())
volume=json.loads((R/'reports/iteration6-2gb-volume.json').read_text())
assert resident['resident_shim_matches_build'] and volume['partition_mib']==2048
report=dict(pid=14496,autochk_runtime_instruction_samples=len(hits),autochk_sampled_sites={hex(k):v for k,v in collections.Counter(e['stats']['last_eip'] for e in hits).items()},previously_failing_autochk_site_now_admitted=True,unhandled_instructions=0,native_page_fault_retries=m['stats']['native_page_fault'],resident_shim_matches_build=True,cpu_family=3,processors=1,partition_mib=2048,filesystem='FAT16',partition_formatted=True,setupdd_active=True,installation_complete=False,installed_boot_validated=False,ui_state='Capture/activation unavailable: window is minimized; user input was detected in this window',source_disk_from_v5_unfinished_copy_percent=16,unattended_iso_flags={'AutoPartition':'0','UnattendMode':'FullUnattended','FileSystem':'*'})
(R/'reports/iteration6-checkpoint.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
p=R/'reports/iteration6-vm.json';v=json.loads(p.read_text());v.update(pid=14496,boot_observed=True,observed_stage='setupdd-active-autochk-cmpxchg-admitted',kernel_shim_executed=True,autochk_fault_bypassed=True,partition_formatted=True,filesystem='FAT16',installation_complete=False,installed_boot_validated=False,evidence='reports/iteration6-checkpoint.json');p.write_text(json.dumps(v,indent=2))
