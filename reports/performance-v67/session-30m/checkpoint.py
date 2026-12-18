from pathlib import Path
import hashlib,json,sys,time,gzip,shutil
d=Path(__file__).resolve().parent
r=d.parents[2];o=d.parent
def h(p):return hashlib.sha256(p.read_bytes()).hexdigest()
cp=o/'checkpoints/20261210-114618-host-reboot-recovery.json'
prev=json.loads(cp.read_text())
checks={k:h(o/k)==v for k,v in prev['sources'].items()}
assert all(checks.values()),checks
dest=o/'checkpoints'/('20261212-session30-'+sys.argv[1]+'.json')
assert not dest.exists()
if sys.argv[1]=='start':
    for filename,k in [('CURRENT-STATE.md','current_state_SHA256'),('INTERRUPTIONS.md','interruptions_SHA256')]:
        target=r/filename
        assert h(target)==prev[k],(filename,h(target),prev[k])
        a=d/(filename+'.prior.gz')
        if not a.exists():a.write_bytes(gzip.compress(target.read_bytes(),mtime=0))
        assert gzip.decompress(a.read_bytes())==target.read_bytes()
    with (r/'INTERRUPTIONS.md').open('a',encoding='utf8') as f:
        f.write('\n\n## 2026-12-12 · Recuperación v67\n\nÚltimo checkpoint verificado 20261210-114618-host-reboot-recovery.json. Run22 sigue incompleto. La siguiente prueba se interrumpió en superopt_ssa_v55 por unsupported sbb al modelar el tamaño del objeto. Se conservan fuente y log. session-30m/allocation_r2.py modela únicamente los 12 bytes verificados y contrasta 2.048 ejecuciones con Unicorn. No consta la causa de la discontinuidad posterior de la sesión del 10. No se relanzaron trabajos antiguos.\n')
with (r/'CURRENT-STATE.md').open('a',encoding='utf8') as f:
    f.write('\n\n## '+time.strftime('%Y-%m-%d %H:%M UTC',time.gmtime())+' · v67 / sesión de 30 minutos\n\n'+sys.argv[2]+'\n')
files=[r/'CURRENT-STATE.md',r/'INTERRUPTIONS.md',o/'obligation-queue.json',cp,o/'XCHG-file-allocation-host-log.txt']
files+=sorted(p for p in d.rglob('*') if p.is_file() and p.suffix not in ('.pyc','.log') and p.stat().st_size < 3000000)
if (r/'SESSION-W2K-386-30MIN-FINAL.md').exists():files.append(r/'SESSION-W2K-386-30MIN-FINAL.md')
with dest.open('x') as f:json.dump(dict(unix=time.time(),prior_sources=checks,free=shutil.disk_usage(r).free,hashes={str(p.relative_to(r)):h(p) for p in files},message=sys.argv[2]),f,indent=2)
print(dest,h(dest),len(files))
