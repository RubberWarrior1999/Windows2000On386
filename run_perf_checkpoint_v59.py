"""Independent sparse clone; hidden v58 harness with unchanged reference binaries."""
import argparse,json,shutil
from perf_storage_v59 import R,OUT,materialize,sha
from recover_windows_v57x import FAT16,install
from boot_profiles_v58 import run

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--label',default='am386-combined');ap.add_argument('--seconds',type=int,default=4200);ap.add_argument('--post-seconds',type=int,default=3900);a=ap.parse_args();assert all(c.isalnum() or c=='-' for c in a.label)
    case=OUT/'windows'/a.label;case.mkdir(parents=True,exist_ok=False);vm=case/'vm';vm.mkdir();base=R/'reports/performance-v58/protected-am386-explorer'
    identity=materialize(OUT/'storage/am386-checkpoint.json',vm/'disk.img');cert=json.loads((base/'MILESTONE-VERIFIED.json').read_text());assert identity['SHA256']==cert['disk_SHA256']
    shutil.copyfile(base/'86box.cfg',vm/'86box.cfg');shutil.copytree(base/'nvr',vm/'nvr')
    for p in vm.rglob('*'):
        if p.is_file():p.chmod(0o666)
    fs=FAT16(vm/'disk.img')
    try:startup=next(p for p in fs.files if p.endswith('/B43PROBE.EXE'))
    finally:fs.close()
    exe=OUT/'probe/probe.exe';change=install(vm/'disk.img',startup,exe.read_bytes());(case/'plan.json').write_text(json.dumps(dict(source_checkpoint_SHA256=identity['SHA256'],clone=identity,changes=[change],config_SHA256=sha(vm/'86box.cfg'),VGA_modified=False,kernel_modified=False,ISO_attached=False,strict_modified=False,protected_modified=False),indent=2))
    run(case,vm,'perf-v59-'+a.label,a.seconds,a.post_seconds)
    result=case/'result.json';r=json.loads(result.read_text())
    if not r.get('stopped_snapshot'):return
    fs=FAT16(vm/'disk.img')
    try:r['own_probe_logs']={p:fs.content(p).decode(errors='replace') for p in ['/B59LOAD.TXT','/B59APP.TXT','/B59SORT.TXT','/B59COPY.TXT'] if p in fs.files}
    finally:fs.close()
    result.write_text(json.dumps(r,indent=2));print(json.dumps(r['own_probe_logs'],indent=2),flush=True)

if __name__=='__main__':main()
