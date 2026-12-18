"""Recover a baseline on the preserved installation's last native board, no v57 candidates."""
import json,shutil,re
from recover_windows_v57x import VM,O,R,h
def main():
    source=R/'vm/windows2000-386-v26';text=(source/'86box.cfg').read_text()
    text=text.replace('windows2000-v26-2gb.img','disk.img');text=text.replace('mouse_type = microtouch_touchpen','mouse_type = none')
    text='\n'.join(line for line in text.splitlines() if not line.startswith('cdrom_'))+'\n'
    assert 'machine = m5ata' in text and 'cpu_family = winchip2a' in text and 'mem_size = 131072' in text and '.iso' not in text.lower()
    backup=O/'asus386-selfboot-config.snapshot'
    if not backup.exists():backup.write_text((VM/'86box.cfg').read_text())
    (VM/'86box.cfg').write_text(text)
    records=[]
    for path in (source/'nvr').glob('*'):
        if path.is_file():shutil.copyfile(path,VM/'nvr'/path.name);records.append(dict(source=str(path),sha256=h(path.read_bytes()),bytes=path.stat().st_size,non_FF_bytes=sum(x!=255 for x in path.read_bytes())))
    (O/'native-control-plan.json').write_text(json.dumps(dict(source_config=str(source/'86box.cfg'),NVR=records,CPU='WinChip2A233 native recovery only',memory_MiB=128,
        diagnostic_shortening_enabled=False,v57_components_enabled=False,source_files_modified=False,ISO_attached=False),indent=2));print('NATIVE RECOVERY CONFIG READY',records,flush=True)
if __name__=='__main__':main()
