"""Freeze research source and receipts, with external disk/CAS identities."""
import hashlib,json,sqlite3,zipfile
from perf_storage_v59 import R,sha
OUT=R/'reports/performance-v60'
def main():
    assert (OUT/'continuation-result.json').exists();target=OUT/'sources-and-evidence.zip';assert not target.exists();paths=set(R.glob('*v60*.py'));paths.add(R/'AGENTS.md');paths.update(OUT.glob('*.md'));paths.update(OUT.glob('*.json'));paths.update((OUT/'native-RAS').glob('*'));paths.update((OUT/'flags').glob('*'));paths.update((OUT/'native-PIT').glob('*.json'));paths.update((OUT/'corpus').glob('*.json'));paths.update((OUT/'corpus/jobs').glob('*/retained/*.json'))
    db=OUT/'corpus/pipeline.sqlite'
    with sqlite3.connect('file:'+str(db)+'?mode=ro',uri=True) as conn:assert conn.execute("SELECT count(*) FROM jobs WHERE state='RUNNING'").fetchone()[0]==0
    rows=[]
    with zipfile.ZipFile(target,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for p in sorted(paths):
            if not p.is_file():continue
            data=p.read_bytes();name=p.relative_to(R).as_posix();z.writestr(name,data);rows.append(dict(path=name,SHA256=hashlib.sha256(data).hexdigest(),bytes=len(data)))
    with zipfile.ZipFile(target) as z:
        assert z.testzip() is None
        for row in rows:assert hashlib.sha256(z.read(row['path'])).hexdigest()==row['SHA256']
    (OUT/'sources-and-evidence-manifest.json').write_text(json.dumps(dict(archive_SHA256=sha(target),entries=rows,roundtrip_verified=True,database_SHA256=sha(db),scope='Research source and result receipts. Includes pre-existing v60-named tools for context, not an execution/certification claim. Disk, RAM, PAGEFILE, ROM binary and corpus database remain separately stored and hash-bound. No standalone Python/86Box distribution or new ISO.'),indent=2));print('FROZEN',len(rows),sha(target))
if __name__=='__main__':main()
