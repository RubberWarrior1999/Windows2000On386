"""Verify published research files with Python's standard library."""
import argparse,gzip,hashlib,json,zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def digest(data):return hashlib.sha256(data).hexdigest()
def rows():return json.loads((ROOT/'evidence/publication-manifest.json').read_text(encoding='utf8'))['files']
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--materialize',metavar='RELATIVE_PATH',help='Recover one compressed report, refusing to overwrite a different existing file')
    parser.add_argument('--output',type=Path,help='Optional new output path inside this checkout')
    args=parser.parse_args()
    selected=rows()
    if args.materialize:
        selected=[r for r in selected if r['path']==args.materialize]
        if len(selected)!=1:parser.error('Use an exact path from publication-manifest.json')
    count=0
    archives={}
    for row in selected:
        rel=Path(row['path']);assert not rel.is_absolute() and '..' not in rel.parts
        path=ROOT/rel
        if row['storage']=='gzip':
            obj=(ROOT/row['object']).resolve();assert obj.is_relative_to(ROOT)
            packed=obj.read_bytes();assert digest(packed)==row['object_sha256']
            data=gzip.decompress(packed)
        elif row['storage']=='zip':
            obj=(ROOT/row['object']).resolve();assert obj.is_relative_to(ROOT)
            if obj not in archives:
                assert digest(obj.read_bytes())==row['object_sha256']
                archives[obj]=zipfile.ZipFile(obj)
            data=archives[obj].read(row['member'])
        else:data=path.read_bytes()
        assert len(data)==row['bytes'] and digest(data)==row['sha256'],row['path']
        if args.materialize:
            target=(args.output or path).resolve();assert target.is_relative_to(ROOT)
            if target.exists():assert digest(target.read_bytes())==row['sha256']
            else:
                target.parent.mkdir(parents=True,exist_ok=True)
                with target.open('xb') as f:f.write(data)
            print('RECOVERED',row['path'],row['sha256'])
        count+=1
    for archive in archives.values():archive.close()
    print('VERIFIED',count,'files')
if __name__=='__main__':main()

