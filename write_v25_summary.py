"""Record live validation separately from the ISO construction checks."""
from pathlib import Path
from datetime import datetime,timezone
import json,hashlib,shutil
R=Path(__file__).resolve().parent
iso=json.loads((R/'reports/iteration25-bus-iso.json').read_text())
pci=json.loads((R/'reports/v24-bus-binding-20261014T0351Z/report.json').read_text())
isa=json.loads((R/'reports/v24-isa-binding-20261014T0410Z/report.json').read_text())
cfg=R/'vm/windows2000-386-v24/86box.cfg'
text=cfg.read_text(encoding='utf-8-sig')
assert 'mouse_type = msbus' in text and 'hdd_01_ide_channel = 0:0' in text
assert 'hdd_02_fn' not in text and 'v25 experimental.iso' in text
saved=R/'reports/v24-isa-binding-20261014T0410Z/86box-working-inport-v25.cfg'
shutil.copy2(cfg,saved)
out={'utc':datetime.now(timezone.utc).isoformat(),'iteration':25,
     'iso':iso['iso'],'iso_sha256':iso['iso_sha256'],'iso_contents_verified':True,
     'fresh_install_tested':False,
     'disk':str(R/'vm/windows2000-386-v24/windows2000-v24-2gb.img'),
     'disk_reused_as_requested':True,'no_additional_2gb_disk_created':True,
     'backup_v23_untouched':True,'kernel_and_cabinets_unchanged':True,
     'registry_values_added':len(pci['changes'])+len(isa['changes']),
     'storage_result':'Supermicro 370SLM reaches Windows after PCI root binding; Mendocino and Samuel observed',
     'input_result':'Microsoft InPort and keyboard functional, directly confirmed by user after ISA bridge binding',
     'other_motherboards_and_mouse_types_verified':False,
     'vm_config':str(cfg),'vm_config_sha256':hashlib.sha256(cfg.read_bytes()).hexdigest(),
     'known_good_config_preserved':str(saved),
     'current_live_session':'User continues manual tests; no forced restart or hardware change at completion',
     'current_live_cd_changed_to_v25':False,
     'diagnosis':str(R/'reports/v24-isa-binding-20261014T0410Z/diagnostico.md')}
(R/'reports/iteration25-summary.json').write_text(json.dumps(out,indent=2)+'\n')
print(json.dumps(out,indent=2))
