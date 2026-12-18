"""Archive final research tools and preserved reader revisions, not an ISO build."""
import hashlib,json,zipfile
from perf_storage_v59 import R,OUT,sha

def main():
    target=OUT/'sources-final.zip';manifest=OUT/'sources-final-manifest.json';assert not target.exists() and not manifest.exists()
    paths=set(R.glob('*v59*.py'))
    for name in ['runtime_harness_v58.py','recover_windows_v57x.py','boot_profiles_v58.py','portable_arithmetic_proofs_v56.py','portable_compaction_v58.py','portable_image_compaction_v58.py','ssa_division_v57x.py','corpus_pipeline_v57x.py','device_text_v58.py','AGENTS.md']:
        paths.add(R/name)
    paths.update((OUT/'probe').glob('*'))
    paths.update((OUT/'windows').glob('*/observer-used.py'))
    rows=[]
    with zipfile.ZipFile(target,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as archive:
        for path in sorted(paths):
            if not path.is_file():continue
            assert path.resolve().is_relative_to(R.resolve())
            raw=path.read_bytes();name=path.relative_to(R).as_posix();archive.writestr(name,raw)
            rows.append(dict(path=name,bytes=len(raw),SHA256=hashlib.sha256(raw).hexdigest()))
    with zipfile.ZipFile(target) as archive:
        assert archive.testzip() is None
        for row in rows:assert hashlib.sha256(archive.read(row['path'])).hexdigest()==row['SHA256']
    manifest.write_text(json.dumps(dict(archive_SHA256=sha(target),entries=rows,roundtrip_verified=True,scope='Final versioned research tools, probe and explicitly preserved reader revisions. Not a complete self-contained Python/86Box distribution, not an ISO build, and not a claim that every earlier launch used the final platform-wrapper source.',external_runtime='Exact 86Box, ROMs, dependency libraries, input binaries, CAS and corpus inventory remain separately identified in reports.'),indent=2))
    print('SOURCES ARCHIVED',len(rows),sha(target))

if __name__=='__main__':main()
