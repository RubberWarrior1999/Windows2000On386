"""Attach the new private disk only after 86Box has been stopped."""
from pathlib import Path
import json,shutil,struct,hashlib
R=Path(__file__).resolve().parent;VM=R/'vm/windows2000-386-v4';cfg=VM/'86box.cfg';backup=VM/'86box.before-2gb.cfg'
report=json.loads((R/'reports/iteration4-2gb-disk.json').read_text());disk=Path(report['disk']);assert disk.parent==VM and not report['attached']
with disk.open('rb') as f:
 mbr=f.read(512);assert hashlib.sha256(mbr).hexdigest()==report['mbr_sha256'];assert struct.unpack_from('<II',mbr,454)==(63,4194304)
assert disk.stat().st_size==report['disk_bytes']
text=cfg.read_text();assert text.count('windows2000-v4-blank.img')==1 and text.count('63, 16, 1024, 0, ide')==1
assert not backup.exists();shutil.copy2(cfg,backup)
text=text.replace('windows2000-v4-blank.img',disk.name).replace('63, 16, 1024, 0, ide','63, 16, 4390, 0, ide');cfg.write_text(text)
report.update(attached=True,config_backup=str(backup));(R/'reports/iteration4-2gb-disk.json').write_text(json.dumps(report,indent=2))
vmpath=R/'reports/iteration4-vm.json';vm=json.loads(vmpath.read_text());vm.update(disk_bytes=report['disk_bytes'],partition_mib=2048,disk=str(disk),observed_stage='restarting-with-2gb-partition',installation_complete=False);vmpath.write_text(json.dumps(vm,indent=2));print('Attached 2048-MiB partition; prior disk and config preserved')
