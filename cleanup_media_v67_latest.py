"""Reversible Windows 2000 media cleanup, explicitly requested 2026-12-14."""
import sys,json,hashlib,os,time,zipfile,shutil,importlib.util
from pathlib import Path
from perf_storage_v59 import *
S=R/'documentation/maintenance-20261214-latest'
KEEP=OUT/'windows/v67-working/vm/disk.img'
ISO=R.parent/'Windows 2000 - 386 installer v43 experimental.iso'
HKEEP='c6e3ad80ceedc6beda50b472ba9902131463cb8fc48e7d7001699e34ae50c7fb'
HISO='b7b54cff46ba4a757c3f65923e67b9084da9a66931fd0697750c20883269493e'
def write(p,v):
    with p.open('x',encoding='utf8') as f:
        json.dump(v,f,ensure_ascii=False,indent=2);f.flush();os.fsync(f.fileno())
def read(p):return json.loads(Path(p).read_text(encoding='utf8'))
def images():return sorted((OUT/'windows').glob('*/vm/disk.img'))
def prepare():
    S.mkdir(parents=True,exist_ok=True);assert not (S/'plan.json').exists()
    paths=images();assert KEEP in paths
    assert list(R.parent.glob('*2000*.iso'))==[ISO]
    assert sha(ISO)==HISO
    candidates=list(OUT.glob('*CAS.json'))+[OUT/'storage/am386-checkpoint.json']
    candidates+=list((OUT/'windows').glob('*/disk-CAS.json'))
    candidates+=list((OUT/'windows').glob('*/deduplicated-storage-v59.json'))
    catalog={}
    for p in candidates:
        j=read(p)
        if 'chunks' in j:catalog.setdefault(j['SHA256'],[]).append(p)
    rows=[];verified=set()
    with zipfile.ZipFile(S/'sidecars.zip','x',zipfile.ZIP_DEFLATED) as z:
        for p in paths:
            case=p.parents[1].name
            with locked_read(p) as f:
                h=hashlib.file_digest(f,'sha256').hexdigest();n=os.fstat(f.fileno()).st_size
            assert h in catalog,(p,h)
            manifest=catalog[h][0];data=read(manifest)
            assert data['bytes']==n
            if h not in verified:assert verify_manifest(manifest)==h;verified.add(h)
            sides=[]
            for side in sorted(p.parent.rglob('*')):
                if side.is_file() and side.suffix.lower() in ('.cfg','.nvr','.bin'):
                    b=side.read_bytes();name=case+'/'+side.relative_to(p.parent).as_posix()
                    z.writestr(name,b);sides.append(dict(name=name,sha=hashlib.sha256(b).hexdigest()))
            row=dict(case=case,path=str(p),SHA256=h,bytes=n,allocated_bytes=allocation(p),keep=p==KEEP,manifest=str(manifest),manifest_SHA256=sha(manifest),full_CAS_stream_verified=True,sidecars=sides,mtime=p.stat().st_mtime)
            rows.append(row);print('VERIFIED',case,h,flush=True)
    with zipfile.ZipFile(S/'sidecars.zip') as z:assert z.testzip() is None
    assert next(x for x in rows if x['keep'])['SHA256']==HKEEP
    # Preserve and fully verify the qualified repaired fallback independently.
    fallback=R/'reports/performance-v67/qualified-working-reference.json'
    f=read(fallback);m=Path(f['manifest'])
    assert sha(m)==f['manifest_SHA256'] and verify_manifest(m)==f['disk_SHA256']
    replay=Path(f['sidecar_replay']);assert sha(replay)==f['sidecar_replay_SHA256']
    write(S/'qualified-fallback.json',dict(reference=str(fallback),reference_sha=sha(fallback),**f))
    recovery=R/'documentation/maintenance-20261203/iso_recovery.py'
    spec=importlib.util.spec_from_file_location('iso_restore',recovery);mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    iso_manifest=read(mod.PACK/'manifest.json');base=next(x for x in iso_manifest['records'] if x['revision']==43)
    assert sha(mod.PACK/base['archive'])==base['archive_sha256']
    assert mod.emit(None,base,lambda b:None)['sha256']==HISO
    pack_hashes={}
    for row in iso_manifest['records']:
        archive=mod.PACK/row['archive'];assert sha(archive)==row['archive_sha256'];pack_hashes[str(archive)]=row['archive_sha256']
    write(S/'iso-verification.json',dict(independent_v43_stream_verified=True,archive_hashes=pack_hashes,recovery_manifest_sha=sha(mod.PACK/'manifest.json')))
    write(S/'plan.json',dict(unix=time.time(),free=shutil.disk_usage(R).free,disks=rows,keep=str(KEEP),iso=str(ISO),sidecar_sha=sha(S/'sidecars.zip'),fallback_sha=sha(S/'qualified-fallback.json'),script_sha=sha(Path(__file__))))
    print('PREPARED',len(rows),'disks',flush=True)
def plan():
    j=read(S/'plan.json');assert sha(Path(__file__))==j['script_sha']
    assert sha(S/'sidecars.zip')==j['sidecar_sha'] and sha(S/'qualified-fallback.json')==j['fallback_sha']
    return j
def execute():
    j=plan()
    assert (S/'RESTAURAR.md').is_file()
    assert sha(KEEP)==HKEEP and sha(ISO)==HISO
    # Reuse the previously reviewed exclusive-handle deletion with exact scope.
    spec=importlib.util.spec_from_file_location('oldcleanup',R/'cleanup_media_perf_v62.py')
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    mod.STAGE=S;mod.KEEP=KEEP;mod.KEEP_SHA=HKEEP;mod.ISO=ISO;mod.ISO_SHA=HISO
    mod.load_plan=lambda:j;mod.images=images
    mod.update_retention=lambda:None
    shutil.copyfile(S/'RESTAURAR.md',S/'REGENERACION-Y-LIMPIEZA.md') if not (S/'REGENERACION-Y-LIMPIEZA.md').exists() else None
    mod.execute()
def restore(case,dest):
    j=plan();record=next(x for x in j['disks'] if x['case']==case)
    assert sha(record['manifest'])==record['manifest_SHA256'] and verify_manifest(record['manifest'])==record['SHA256']
    if dest is None:print('RECOVERY_VERIFIED',case,record['SHA256']);return
    target=Path(dest).resolve();assert target.is_relative_to(OUT.resolve()) and not target.exists()
    assert not target.parent.exists() or not any(target.parent.iterdir()),'Use an empty output folder'
    with zipfile.ZipFile(S/'sidecars.zip') as z:
        side=[]
        for row in record['sidecars']:
            rel=Path(row['name']).relative_to(case);p=(target.parent/rel).resolve()
            assert p.is_relative_to(target.parent) and p!=target
            b=z.read(row['name']);assert hashlib.sha256(b).hexdigest()==row['sha'];side.append((p,b))
    print(materialize(record['manifest'],target))
    for p,b in side:
        p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
if __name__=='__main__':
    if sys.argv[1]=='prepare':prepare()
    elif sys.argv[1]=='execute':execute()
    elif sys.argv[1]=='verify':restore(sys.argv[2],None)
    elif sys.argv[1]=='restore':restore(sys.argv[2],sys.argv[3])

