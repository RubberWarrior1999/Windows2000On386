"""Add a verified research supplement; retain previous v60 archive verbatim."""
import hashlib,json,zipfile
from perf_storage_v59 import R,sha
OUT=R/'reports/performance-v60'
def main():
    previous=OUT/'sources-and-evidence.zip';expected='93e946e2bd7255bfbd4b87af85c79d047087098fafd561c7e3439c6abb464e4e';assert sha(previous)==expected
    archive=OUT/'forward-roll-supplement.zip';assert not archive.exists()
    files=[R/'prove_forward_roll_v60.py',R/'test_forward_roll_v60.py',R/'freeze_forward_roll_v60.py',OUT/'FORWARD-ROLL-ES.md',OUT/'RAS-ES.md',OUT/'RESULTADO-ES.md']
    for folder in ['forward-roll','forward-roll-r2']:files+=list((OUT/folder).glob('*'))
    for name in ['split64_external_observer.smt2','restart_input_clobbered.smt2','restart_after_commit_duplicate.smt2','ABA-version-loss.json','ABA-version-loss.smt2']:files.append(OUT/'native-RAS'/name)
    rows=[]
    with zipfile.ZipFile(archive,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for p in sorted(files):
            assert p.is_file();raw=p.read_bytes();name=p.relative_to(R).as_posix();z.writestr(name,raw);rows.append(dict(path=name,bytes=len(raw),SHA256=hashlib.sha256(raw).hexdigest()))
    with zipfile.ZipFile(archive) as z:
        assert z.testzip() is None
        for row in rows:assert hashlib.sha256(z.read(row['path'])).hexdigest()==row['SHA256']
    assert sha(previous)==expected
    (OUT/'forward-roll-supplement-manifest.json').write_text(json.dumps(dict(archive_SHA256=sha(archive),earlier_archive_SHA256=expected,earlier_archive_unchanged=True,roundtrip_verified=True,entries=rows,primary_sources=[dict(url='https://man.netbsd.org/ras.9',scope='RAS restart and debugger interaction'),dict(url='https://raw.githubusercontent.com/NetBSD/src/trunk/sys/kern/kern_ras.c',scope='Published revision 1.44; lookup returns range start'),dict(url='https://raw.githubusercontent.com/torvalds/linux/v6.12/arch/arm/kernel/entry-armv.S',scope='Tagged Linux source: UP/MMU helper and exception fixups; not an original v3.1 code audit'),dict(url='https://docs.kernel.org/6.12/arch/arm/kernel_user_helpers.html',scope='Documented helper ABI and introduction'),dict(url='https://www.read.seas.harvard.edu/~kohler/class/04f-aos/ref/i386/s11_02.htm',scope='Intel 80386 primary manual reproduced by university')],scope='Conceptual research, decoded modular arithmetic proofs and counterexample regressions only. No RAS or forward-roll cycle measurements, no binary integration, no automatic transfer of OS/architecture certificates.'),indent=2));print('SUPPLEMENT',len(rows),sha(archive))
if __name__=='__main__':main()
