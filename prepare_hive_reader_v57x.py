"""Fetch a pinned pure Python reader into the private research dependency folder."""
import hashlib,io,json,urllib.request,zipfile
from pathlib import Path
R=Path(__file__).resolve().parent;O=R/'reports/performance-v57/extension/infrastructure/hive-deps'
def main():
    metadata=json.load(urllib.request.urlopen('https://pypi.org/pypi/python-registry/1.3.1/json'))
    item=next(x for x in metadata['urls'] if x['filename'].endswith('.whl'))
    raw=urllib.request.urlopen(item['url']).read();assert hashlib.sha256(raw).hexdigest()==item['digests']['sha256']
    O.mkdir(exist_ok=True);archive=zipfile.ZipFile(io.BytesIO(raw))
    for member in archive.infolist():
        target=(O/member.filename).resolve();assert target.is_relative_to(O.resolve())
        if member.is_dir():target.mkdir(parents=True,exist_ok=True)
        else:target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(archive.read(member))
    (O/'source.json').write_text(json.dumps(dict(version='1.3.1',wheel=item['filename'],url=item['url'],sha256=item['digests']['sha256']),indent=2));print('PINNED REGISTRY READER EXTRACTED')
if __name__=='__main__':main()
