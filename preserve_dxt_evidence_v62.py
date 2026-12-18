"""Read-only preservation check and immutable source bundle for this revision."""
import argparse,datetime,hashlib,json,shutil,sys
from pathlib import Path
from active_helpers_v58 import R,read,sha,dependency
from contracts_v61 import OUT,put

def preservation():
    expected=[(R.parent/'Windows 2000 - 386 installer v43 experimental.iso','b7b54cff46ba4a757c3f65923e67b9084da9a66931fd0697750c20883269493e'),(R/'reports/performance-v58/protected-am386-explorer/disk.img','832ec9db058ea049ccbea594c7442a6104cdfeceb21ff6b6bfec23d05f581d88'),(R/'reports/movzx-v47/windows/486/disk.img','caf6108903b3c49f6f79aa94e13e3187895699a667f7591990482c098969eb8c')]
    rows=[]
    for path,wanted in expected:
        with path.open('rb') as f:actual=hashlib.file_digest(f,'sha256').hexdigest()
        assert actual==wanted,(path,actual,wanted)
        rows.append(dict(path=str(path),sha256=actual,bytes=path.stat().st_size,unchanged=True));print('Protected hash unchanged:',path.name,flush=True)
    put('DXTMSFT/protected-media-verification-v62.json',dict(rows=rows,UTC=datetime.datetime.now(datetime.timezone.utc).isoformat(),read_only=True,all_passed=True))

def archive():
    target=OUT/'DXTMSFT/reproduction-v62';target.mkdir(exist_ok=True)
    names=['contracts_v61.py','dxt_shared_v61.py','stack_contracts_v62.py','dxt_fault_rom_v61.py','dxt_relay_faults_v62.py','dxt_permutation_costs_v61.py','joint_permutation_costs_v62.py','near_atomic_permutation_costs_v62.py','dxt_guard_context_v62.py','dxt_guard_costs_v62.py','dxt_structural_v61.py','permutation_corpus_v62.py','cross_permutation_helpers_v62.py','generalize_dxt_relays_v62.py','retain_permutation_seeds_v62.py','run_dxt_benchmarks_v62.py','dxt_windows_frequency_v61.py','dxt_mm_v62.h','diagnose_dxt_guest_v62.py','retry_dxt_windows_v62.py','validate_dxt_guest_v62.py','validate_dxt_windows_results_v62.py','test_dxt_v61.py','test_dxt_v62.py','test_permutation_grammar_v62.py','report_dxt_v62.py','preserve_dxt_evidence_v62.py','compressed_lab_copy_v62.py','cleanup_dxt_labs_v62.py','compress_dxt_evidence_v62.py']
    sources=[R/name for name in names+['validate_dxt_final_v62.py']]+[R.parent/'superopt-shared-ssa-v61'/name for name in ['flag_grammar.py','stack_liveness.py','permutation_grammar.py']]
    rows=[]
    for path in sources:
        relative=path.relative_to(R.parent);destination=target/'sources'/relative;destination.parent.mkdir(parents=True,exist_ok=True);raw=path.read_bytes()
        if destination.exists():assert destination.read_bytes()==raw,'Archive is immutable; use a new revision'
        else:destination.write_bytes(raw)
        rows.append(dict(source=str(path),archive=str(destination),sha256=sha(raw),bytes=len(raw)))
    for name in ['B43PROBE.EXE','workload.c','DXTMSFT.DLL','instrumentation.json']:
        path=OUT/'DXTMSFT/windows-frequency'/name;dest=target/'guest-inputs'/name;dest.parent.mkdir(exist_ok=True);raw=path.read_bytes()
        if dest.exists():assert dest.read_bytes()==raw
        else:dest.write_bytes(raw)
        rows.append(dict(source=str(path),archive=str(dest),sha256=sha(raw),bytes=len(raw)))
    z=dependency('z3');cs=dependency('capstone');uc=dependency('unicorn')
    manifest=dict(files=rows,python=sys.version,z3=z.get_version_string(),capstone=cs.__version__,unicorn=uc.__version__,workspace_dependencies_retained=True,ISO_rebuild_or_modification=False,requires_original_workspace_and_86Box=True,source_reports=str(OUT/'DXTMSFT/INFORME.md'),architectural_sources=['https://pdos.csail.mit.edu/6.828/2018/readings/i386/XCHG.htm','https://pdos.csail.mit.edu/6.828/2018/readings/i386/s09_08.htm'],integration_certificate=None)
    put('DXTMSFT/reproduction-v62/manifest.json',manifest);print('Archived source/input files:',len(rows),flush=True)

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('action',choices=['preservation','archive']);a=ap.parse_args();globals()[a.action]()
