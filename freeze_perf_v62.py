"""Hash-locked references and a verified, versioned research bundle."""
import argparse,hashlib,json,sqlite3,zipfile
from perf_storage_v59 import R,sha,locked_read,OUT as STORE
OUT=R/'reports/performance-v62'
def protect():
    sources=[(R.parent/'Windows 2000 - 386 installer v43 experimental.iso','b7b54cff46ba4a757c3f65923e67b9084da9a66931fd0697750c20883269493e'),(R/'reports/performance-v58/protected-am386-explorer/disk.img','832ec9db058ea049ccbea594c7442a6104cdfeceb21ff6b6bfec23d05f581d88'),(STORE/'windows/am386-combined-resume/vm/disk.img','62dafbd11bb16542c6d589bf570399fcd910b24121d9bb93a30aea63e7c8ca8f'),(R/'reports/performance-v60/sources-and-evidence.zip','93e946e2bd7255bfbd4b87af85c79d047087098fafd561c7e3439c6abb464e4e'),(R/'reports/performance-v60/forward-roll-supplement.zip','10092f8bf456ecab0177517b46e0f068c4a2c6aae0edd620eab94b44279787a6'),(R/'reports/performance-v61/sources-and-results.zip','09a6af814a1b2738745e8495d6f67d85095fdca2615e5dafbe7d579bc90accc8')];rows=[]
    for path,expected in sources:
        with locked_read(path) as f:digest=hashlib.file_digest(f,'sha256').hexdigest()
        assert digest==expected,(str(path),digest);rows.append(dict(path=str(path),SHA256=digest,unchanged=True))
    (OUT/'protected-verification.json').write_text(json.dumps(dict(all_match=True,files=rows),indent=2));print('PROTECTED',len(rows),'full hashes match',flush=True)
def archive():
    assert 'PILOTO_FINAL_PENDIENTE' not in (OUT/'RESULTADO-ES.md').read_text(encoding='utf-8')
    target=OUT/'sources-and-results.zip';assert not target.exists();frozen=OUT/'corpus/frozen-v62.sqlite';assert not frozen.exists()
    with sqlite3.connect('file:'+str(OUT/'corpus/pipeline.sqlite')+'?mode=ro',uri=True) as src,sqlite3.connect(frozen) as dst:
        assert src.execute("SELECT count(*) FROM jobs WHERE state='RUNNING'").fetchone()[0]==0;src.backup(dst)
    # External dependencies are hashed and included as source, never given a
    # certificate merely because the prior project supplied them.
    files=set(R.glob('*perf_v62.py'));files.update(R.glob('*perf_v62.c'));files.update([R/'perf_active_pit_v62.py',R/'perf_exact_pit_v62.py',R/'dispatch_active_pit_v62.py',R/'AGENTS.md',R/'optimization_policy_v55.json',R/'synth_x86_perf_v61.py',R/'superopt_ssa_v55.py',R/'lea_sequences_v53.py',R/'portable_division_audit_v57.py',R/'arithmetic_knownbits_v56.py',R/'portable_arithmetic_proofs_v56.py',R/'corpus_retention_v60.py',R/'corpus_pipeline_v57x.py',R/'constant_costs_v56.py',R/'owned_transition_v60.py',R/'runtime_harness_v58.py',R/'boot_profiles_v58.py',R/'recover_windows_v57x.py',R/'perf_storage_v59.py',R/'run_persistence_v60.py',R/'build_checkpoint_probes_v58.py',R/'run_component_pilot_perf_v62.py'])
    for p in OUT.rglob('*'):
        if not p.is_file() or p==target or p.suffix not in ['.json','.md','.csv','.smt2','.py','.c','.h','.sqlite','.png','.cfg','.nvr']:continue
        if p.name=='pipeline.sqlite':continue
        files.add(p)
    files.update((OUT/'active').glob('*'))
    for folder in OUT.glob('*pilot*'):
        if folder.is_dir():files.update(folder.glob('*.exe'))
    for name in json.loads((OUT/'toolchain.json').read_text())['source_SHA256']:
        p=__import__('pathlib').Path(name)
        if p.resolve().is_relative_to(R.resolve()):files.add(p)
        else:
            dest=OUT/'model-sources'/p.name;dest.parent.mkdir(exist_ok=True);dest.write_bytes(p.read_bytes());files.add(dest)
    for prefix in ['perf-v62-active-','perf-v62-exact-']:
        for folder in (R/'reports').glob(prefix+'*'):
            if (folder/'result.json').exists():files.add(folder/'result.json')
    # Copy closed experiment receipts and CAS manifests; raw disks, memory,
    # pagefiles, emulator and ROM media remain separate, content-addressed.
    for label in ['v62-native-resume','v62-component-pilot','v62-pilots-r2','v62-pilots-r3','v62-pilots-r4','v62-pilots-r5','v62-pilots-r6']:
        case=STORE/'windows'/label
        files.update((case/'vm').glob('*.cfg'));files.update((case/'vm/nvr').glob('*'))
        for name in ['plan.json','result.json','persistence.json','component.json','pilots.json','before-binaries.json']:
            if (case/name).exists():files.add(case/name)
        p=STORE/(label+'-disk-CAS.json')
        if p.exists():files.add(p)
        rt=R/'reports'/('perf-'+label)
        if (rt/'result.json').exists():files.add(rt/'result.json')
        if (rt/'kernel-patch-fingerprints.json').exists():files.add(rt/'kernel-patch-fingerprints.json')
    rows=[]
    with zipfile.ZipFile(target,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for p in sorted(files):
            if not p.is_file():continue
            assert p.resolve().is_relative_to(R.resolve());data=p.read_bytes();name=p.relative_to(R).as_posix();z.writestr(name,data);rows.append(dict(path=name,bytes=len(data),SHA256=hashlib.sha256(data).hexdigest()))
    with zipfile.ZipFile(target) as z:
        assert z.testzip() is None
        for row in rows:assert hashlib.sha256(z.read(row['path'])).hexdigest()==row['SHA256']
    (OUT/'archive-manifest.json').write_text(json.dumps(dict(archive_SHA256=sha(target),entries=rows,roundtrip_verified=True,frozen_database_SHA256=sha(frozen),scope='Research source and receipts; active images, exact emulator/dependencies and CAS objects are separate. No Windows/ISO release certificate.'),indent=2));print('ARCHIVED',len(rows),sha(target),flush=True)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--protect',action='store_true');a=p.parse_args();protect() if a.protect else archive()
