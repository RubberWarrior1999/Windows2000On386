"""Additive retry after proving the guest system volume is D:, not assumed C:."""
import argparse,sys,subprocess
from dxt_windows_frequency_v61 import LAB,R,read,sha,put,build,refresh_probe,FAT16,digest

def prepare():
    old=LAB/'B43PROBE.EXE';digest_before=sha(old.read_bytes());archive=LAB/'probe-history'/digest_before;archive.mkdir(parents=True,exist_ok=True)
    for name in ['B43PROBE.EXE','workload.c','instrumentation.json']:
        p=archive/name
        if p.exists():assert p.read_bytes()==(LAB/name).read_bytes()
        else:p.write_bytes((LAB/name).read_bytes())
    build()
    q=subprocess.run([sys.executable,str(R/'validate_dxt_guest_v62.py')],cwd=R,creationflags=0x08000000);assert q.returncode==0
    refresh_probe()
    put('DXTMSFT/windows-frequency/system-drive-fix-v62.json',dict(previous_probe_sha256=digest_before,new_probe_sha256=sha(old.read_bytes()),evidence='loader-diagnosis-v62.json',change='GetWindowsDirectoryA supplies the guest volume for log and COW backing file',scope='Only stopped disposable clone'))

def run(tag,seconds,post_seconds):
    from boot_profiles_v58 import run as private
    assert tag.replace('-','').isalnum()
    case=LAB/('run-protected-v58-'+tag);case.mkdir(exist_ok=False)
    private(case,LAB/'vm-protected-v58','v62-dxt-windows-protected-am386-'+tag,seconds,post_seconds)
    fs=FAT16(LAB/'vm-protected-v58/disk.img')
    try:log=fs.content('/DXT61.TXT').decode(errors='replace') if '/DXT61.TXT' in fs.files else None
    finally:fs.close()
    plan=read(LAB/'plan-protected-v58.json');assert digest(plan['source'])==plan['source_sha256']
    put('DXTMSFT/windows-frequency/guest-log-protected-v58-'+tag+'.json',dict(log=log,completed=bool(log and 'after ' in log and 'COMPLETE' in log),MM_AB_completed=bool(log and 'MM62 COMPLETE' in log),frequency_qualified=False,probe_sha256=plan['workload_sha256'],remaining='Validate every A/B row, CPU, bindings and counters before qualifying workload'))
    print('Retry guest output present:',bool(log),flush=True)

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('action',choices=['prepare','run']);ap.add_argument('--tag',default='r3');ap.add_argument('--seconds',type=int,default=1500);ap.add_argument('--post-seconds',type=int,default=1200);a=ap.parse_args()
    prepare() if a.action=='prepare' else run(a.tag,a.seconds,a.post_seconds)
