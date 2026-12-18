"""Supplement the earlier archive; preserve its bytes and all closed evidence."""
import hashlib,json,zipfile
from perf_storage_v59 import R,OUT,sha

def main():
    target=OUT/'sources-persistence-20261205.zip';manifest=OUT/'sources-persistence-20261205-manifest.json';assert not target.exists() and not manifest.exists()
    prior=OUT/'sources-final.zip';prior_hash=sha(prior);paths=set(R.glob('*v59*.py'))
    for name in ['AGENTS.md','optimization_policy_v55.json','runtime_harness_v58.py','boot_profiles_v58.py','recover_windows_v57x.py','prepare_movzx_windows_v47.py','build_sfc_policy_v18.py','portable_arithmetic_proofs_v56.py','ssa_division_v57x.py','corpus_pipeline_v57x.py']:
        paths.add(R/name)
    for name in ['RESULTADO-ES.md','REPRODUCIR-ES.md','catalog-final.json','catalog-PIT.csv','CATALOGO-PIT.md']:
        paths.add(OUT/name)
    paths.update((OUT/'persistence').rglob('*.json'))
    for folder in ['sfc-trace-r2','ntdll-trace-staged']:
        for ext in ['*.asm','*.dll']:paths.update((OUT/'persistence'/folder).glob(ext))
    for name in ['SP4.CAB','build.ddf']:paths.add(OUT/'persistence/source-aligned'/name)
    paths.update((OUT/'compaction/dispatch-contract').glob('*'))
    for name in ['pipeline-progress.json','preserved-core-audit-tranche4.json']:paths.add(OUT/'corpus'/name)
    for name in ['am386-sfc-trace-r2','am386-sfc-trace-long','am386-source-aligned-reboots']:
        paths.update((OUT/'windows'/name).rglob('*.json'));paths.update((OUT/'windows'/name/'vm').glob('86box.cfg'));paths.update((OUT/'windows'/name/'vm/nvr').glob('*'))
    for label in ['perf-v59-am386-sfc-trace-r2-boot01','perf-v59-am386-sfc-trace-long','perf-v59-am386-source-aligned-boot01','perf-v59-am386-source-aligned-boot02','perf-v59-am386-source-aligned-boot03']:
        for name in ['result.json','kernel-patch-fingerprints.json']:paths.add(R/'reports'/label/name)
    rows=[]
    with zipfile.ZipFile(target,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for p in sorted(paths):
            if not p.is_file():continue
            assert p.resolve().is_relative_to(R.resolve());raw=p.read_bytes();name=p.relative_to(R).as_posix();z.writestr(name,raw);rows.append(dict(path=name,bytes=len(raw),SHA256=hashlib.sha256(raw).hexdigest()))
    with zipfile.ZipFile(target) as z:
        assert z.testzip() is None
        for row in rows:assert hashlib.sha256(z.read(row['path'])).hexdigest()==row['SHA256']
    assert sha(prior)==prior_hash
    manifest.write_text(json.dumps(dict(archive_SHA256=sha(target),entries=rows,roundtrip_verified=True,earlier_archive_SHA256=prior_hash,earlier_archive_unchanged=True,scope='Research source/evidence supplement. Exact CAB and private tracer DLLs included. RAM, PAGEFILE and disks remain separately compressed or CAS-addressed, and are not self-contained in this ZIP. External Python dependencies, exact 86Box/ROMs and source images must retain their separately documented identities. No production promotion.'),indent=2));print('SUPPLEMENT',len(rows),sha(target))

if __name__=='__main__':main()
