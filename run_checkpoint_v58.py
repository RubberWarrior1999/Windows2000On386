"""Always run a writable independent copy of the protected Am386 checkpoint."""
import argparse,json,shutil
from recover_windows_v57x import R,locked_copy,install,FAT16
from investigate_boot_v58 import OUT
from boot_profiles_v58 import run
from guarded_clone_v58 import copy as guarded_copy
def main():
    ap=argparse.ArgumentParser();ap.add_argument('kind',choices=['graphics','applications']);ap.add_argument('--seconds',type=int,default=1800);ap.add_argument('--post-seconds',type=int,default=1500);ap.add_argument('--tag');ap.add_argument('--probe');ap.add_argument('--reuse-archived');args=ap.parse_args()
    protected=OUT/'protected-am386-explorer';cert=json.loads((protected/'MILESTONE-VERIFIED.json').read_text());assert cert['simultaneous_capture']
    required=(0 if args.reuse_archived else (protected/'disk.img').stat().st_size)+(2<<30)
    if shutil.disk_usage(OUT).free<required:raise OSError('HOST_STORAGE_BUDGET: clone plus 2 GiB reserve unavailable; no VM started')
    label='checkpoint-'+(args.tag or args.kind);assert all(c.isalnum() or c=='-' for c in label)
    case=OUT/'windows'/label;case.mkdir(exist_ok=False);vm=case/'vm';vm.mkdir();donor=OUT/'windows'/args.reuse_archived/'vm/disk.img' if args.reuse_archived else None;assert guarded_copy(protected/'disk.img',vm/'disk.img',reuse_from=donor)==cert['disk_SHA256']
    shutil.copyfile(protected/'86box.cfg',vm/'86box.cfg');shutil.copytree(protected/'nvr',vm/'nvr')
    for p in vm.rglob('*'):
        if p.is_file():assert p.resolve().is_relative_to(vm.resolve());p.chmod(0o666)
    manifest=json.loads((OUT/'checkpoint-probes/manifest.json').read_text());exe=R.__class__(args.probe or manifest[args.kind]['executable']);fs=FAT16(vm/'disk.img')
    try:startup=next(p for p in fs.files if p.endswith('/B43PROBE.EXE'))
    finally:fs.close()
    change=install(vm/'disk.img',startup,exe.read_bytes());(case/'plan.json').write_text(json.dumps(dict(source_checkpoint_sha256=cert['disk_SHA256'],changes=[change],VGA_modified=False,kernel_modified=False,CPU_configuration_modified=False,strict_modified=False,ISO_attached=False),indent=2))
    run(case,vm,'v58-'+label,args.seconds,args.post_seconds)
    # Parent runner retains old log names; explicitly collect the new probe logs.
    path=case/'result.json';result=json.loads(path.read_text());fs=FAT16(vm/'disk.img')
    try:result['checkpoint_probe_logs']={p:fs.content(p).decode(errors='replace') for p in ['/B58MIR.TXT','/B58MR2.TXT','/B58APP.TXT','/B58CMD.TXT','/B58CHD.TXT','/B58STD.TXT','/B58LOD.TXT'] if p in fs.files}
    finally:fs.close()
    result['checkpoint_cold_boot_Explorer']=any(p['name'].lower()=='explorer.exe' for p in result.get('processes',[]));path.write_text(json.dumps(result,indent=2));print(json.dumps(result['checkpoint_probe_logs'],indent=2),flush=True)
if __name__=='__main__':main()
