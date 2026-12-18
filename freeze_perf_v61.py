"""Protected identity check and verified v61 source/result archive."""
import hashlib,json,sqlite3,zipfile
from perf_storage_v59 import R,sha,locked_read
OUT=R/'reports/performance-v61'
def protect():
    sources=[(R.parent/'Windows 2000 - 386 installer v43 experimental.iso','b7b54cff46ba4a757c3f65923e67b9084da9a66931fd0697750c20883269493e'),(R/'reports/performance-v58/protected-am386-explorer/disk.img','832ec9db058ea049ccbea594c7442a6104cdfeceb21ff6b6bfec23d05f581d88'),(R/'reports/performance-v59/windows/am386-combined-resume/vm/disk.img','62dafbd11bb16542c6d589bf570399fcd910b24121d9bb93a30aea63e7c8ca8f'),(R/'reports/performance-v60/sources-and-evidence.zip','93e946e2bd7255bfbd4b87af85c79d047087098fafd561c7e3439c6abb464e4e'),(R/'reports/performance-v60/forward-roll-supplement.zip','10092f8bf456ecab0177517b46e0f068c4a2c6aae0edd620eab94b44279787a6')];rows=[]
    for path,expected in sources:
        with locked_read(path) as f:digest=hashlib.file_digest(f,'sha256').hexdigest()
        assert digest==expected,(path,digest);rows.append(dict(path=str(path),SHA256=digest,unchanged=True))
    (OUT/'protected-verification.json').write_text(json.dumps(dict(all_match=True,files=rows),indent=2));print('PROTECTED',len(rows),'full hashes match',flush=True)
def archive():
    target=OUT/'sources-and-results.zip';assert not target.exists();frozen=OUT/'corpus/frozen-v61.sqlite';assert not frozen.exists()
    with sqlite3.connect('file:'+str(OUT/'corpus/pipeline.sqlite')+'?mode=ro',uri=True) as src,sqlite3.connect(frozen) as dst:
        assert src.execute("SELECT count(*) FROM jobs WHERE state='RUNNING'").fetchone()[0]==0;src.backup(dst)
    files=set(R.glob('*perf_v61.py'));files.update([R/'perf_synthesis_pit_v61.py',R/'dispatch_synthesis_pit_v61.py',R/'AGENTS.md',R/'superopt_ssa_v55.py',R/'lea_sequences_v53.py',R/'portable_division_audit_v57.py',R/'corpus_retention_v60.py',R/'corpus_pipeline_v57x.py',R/'constant_costs_v56.py']);files.update(OUT.glob('*.json'));files.update(OUT.glob('*.md'));files.add(OUT/'PIT.csv');files.add(frozen)
    for directory in ['sources','proofs','proofs-canonical','synthesis','synthesis-r2']:
        files.update((OUT/directory).glob('*'))
    for p in OUT.glob('PIT-batch-*'):
        if p.is_dir():files.update(p.glob('*.json'))
    files.update((OUT/'corpus').glob('*.json'));files.update((OUT/'corpus/jobs').glob('*/retained/*.json'))
    rows=[]
    with zipfile.ZipFile(target,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for p in sorted(files):
            if not p.is_file():continue
            assert p.resolve().is_relative_to(R.resolve());data=p.read_bytes();name=p.relative_to(R).as_posix();z.writestr(name,data);rows.append(dict(path=name,bytes=len(data),SHA256=hashlib.sha256(data).hexdigest()))
    with zipfile.ZipFile(target) as z:
        assert z.testzip() is None
        for row in rows:assert hashlib.sha256(z.read(row['path'])).hexdigest()==row['SHA256']
    (OUT/'archive-manifest.json').write_text(json.dumps(dict(archive_SHA256=sha(target),entries=rows,roundtrip_verified=True,frozen_database_SHA256=sha(frozen),scope='Versioned research source, proof serialization mapping, result receipts and frozen queue. External source binaries, exact Python/native dependencies, 86Box, ROMs and raw measurement captures remain separately identified; not an ISO build or a standalone emulator distribution. No integration or whole-system certificate.'),indent=2));print('ARCHIVED',len(rows),sha(target))
if __name__=='__main__':
    import sys
    if '--protect' in sys.argv:protect()
    else:archive()
