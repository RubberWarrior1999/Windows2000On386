"""Preserve the booted native control and prepare an isolated real DX2 model."""
import json,shutil
from recover_windows_v57x import R,O,VM,FAT16,locked_copy
def main():
    baseline=O/'native-functional-baseline';baseline.mkdir(exist_ok=True)
    checksum=locked_copy(VM/'disk.img',baseline/'disk.img')
    shutil.copyfile(VM/'86box.cfg',baseline/'86box.cfg')
    if not (baseline/'nvr').exists():shutil.copytree(VM/'nvr',baseline/'nvr')
    fs=FAT16(VM/'disk.img')
    try:
        logs={name:fs.content(name).decode('ascii',errors='replace') for name in ['/B47LOG.TXT','/B43LOG.TXT'] if name in fs.files}
    finally:fs.close()
    source=R.parent/'xp486-cpuid/vm/86box52-dx2-v3';config=(source/'86box.cfg').read_text()
    config=config.replace('cpu_family = pentium_p24t','cpu_family = i486dx2').replace('cpu_multi = 2.5','cpu_multi = 2').replace('cpu_speed = 83333333','cpu_speed = 66666666').replace('cpu_use_dynarec = 1','cpu_use_dynarec = 0')
    config=config.replace('hdd_01_fn = boot-cd-classic.img','hdd_01_fn = boot.img').replace('hdd_02_parameters = 63, 16, 4096','hdd_02_parameters = 63, 16, 4390').replace('mouse_type = ps2','mouse_type = none')
    config='\n'.join(line for line in config.splitlines() if not line.startswith('cdrom_'))+'\n'
    assert '.iso' not in config.lower() and 'cpu_family = i486dx2' in config
    (VM/'86box.cfg').write_text(config)
    for path in (source/'nvr').glob('4dps.*'):shutil.copyfile(path,VM/'nvr'/path.name)
    report=dict(status='NATIVE_CONTROL_SAVED_DX2_BOOT_PENDING',baseline_disk_sha256=checksum,native_baseline_logs=logs,
        baseline_boot_report=str(R/'reports/v57x-recovery-nativegraphics13/result.json'),CPU='Intel i486DX2-66 interpreter',board='4dps',no_timing_certificates_imported=True,ISO_attached=False,source_disk_modified=False)
    (O/'dx2-plan.json').write_text(json.dumps(report,indent=2));print('FUNCTIONAL NATIVE CONTROL SAVED; DX2 LAB READY',checksum,flush=True)
if __name__=='__main__':main()
