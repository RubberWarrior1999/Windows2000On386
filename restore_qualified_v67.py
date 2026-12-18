"""Verify or restore repaired v67 with exact sidecars."""
from cleanup_media_v67_latest import *
def main(dest=None):
    f=read(R/'reports/performance-v67/qualified-working-reference.json')
    assert sha(f['manifest'])==f['manifest_SHA256']
    assert sha(f['sidecar_replay'])==f['sidecar_replay_SHA256']
    side=read(f['sidecar_replay']);archive=Path(side['sidecar_archive'])
    with zipfile.ZipFile(archive) as z:
        assert z.testzip() is None
        contents=[]
        for row in side['sidecars']:
            rel=Path(row['name']);assert not rel.is_absolute() and '..' not in rel.parts
            b=z.read(row['name']);assert hashlib.sha256(b).hexdigest()==row['SHA256']
            contents.append((rel,b))
    assert verify_manifest(f['manifest'])==f['disk_SHA256']
    result=dict(disk=f['disk_SHA256'],archive=str(archive),archive_sha=sha(archive),sidecars_verified=len(contents),manifest=f['manifest'],manifest_sha=f['manifest_SHA256'])
    if dest is None:
        print(json.dumps(result,indent=2));return result
    target=Path(dest).resolve()
    assert target.is_relative_to(OUT.resolve()) and not target.exists()
    assert not target.parent.exists() or not any(target.parent.iterdir())
    assert target.name=='disk.img'
    materialize(f['manifest'],target,reserve_bytes=25_000_000_000)
    for rel,b in contents:
        p=target.parent/rel;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
    write(target.parent/'RECOVERY-VERIFIED.json',result)
    print(json.dumps(result,indent=2))
if __name__=='__main__':main(sys.argv[1] if len(sys.argv)>1 else None)

