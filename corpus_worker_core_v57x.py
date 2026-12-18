"""Content-bound read-only scanner. One process per image bounds decoder/RAM failures."""
import contextlib,hashlib,json,sys,time
from pathlib import Path
import portable_division_audit_v57 as division
import portable_permutation_audit_v57 as permutation
R=Path(__file__).resolve().parent;O=R/'reports/performance-v57/extension'
sys.path.insert(0,str(O/'infrastructure'))
from content_cache import Store

def run(jobfile):
    job=json.loads(Path(jobfile).read_text());source=Path(job['path']);began=time.monotonic()
    with source.open('rb') as stream:actual=hashlib.file_digest(stream,'sha256').hexdigest()
    assert actual==job['sha256'],'Source changed or declared content address invalid'
    root=O/'jobs'/job['key'];root.mkdir(parents=True,exist_ok=True)
    with (root/'scanner.log').open('w') as log,contextlib.redirect_stdout(log):
        if job['format'] not in ['PE','NE']:
            report=dict(status='UNSUPPORTED_LOADER_FORMAT',format=job['format'],source_sha256_verified=True,certified_candidates=0)
        else:
            graphs,raw=division.graphs(source)
            division.graphs=lambda path:(graphs,raw);permutation.graphs=lambda path:(graphs,raw)
            first=division.run(source,root/'division.json');second=permutation.run(source,root/'permutations.json',job.get('detours'))
            report=dict(status='READ_ONLY_SCAN_COMPLETE',division_report=str(root/'division.json'),permutation_report=str(root/'permutations.json'),
                source_sha256_verified=True,divisions=first['counts'].get('div',0)+first['counts'].get('idiv',0),
                division_discoveries=len(first['candidates']),permutation_discoveries=len(second['candidates']),
                locally_verified_detour_sites=sum(g['locally_verified_detour_sites'] for g in second['graphs']),
                priority_permutation_windows=sum(c['priority']=='LOCAL_ATOMIC_DETOUR_FUNCTION' for c in second['candidates']),
                unknown_indirect_jumps=sum(g['unknown_indirect_jumps'] for g in first['graphs']),
                all_known_CFG_fixed_points_complete=all(g['fixed_point']['complete'] for g in first['graphs']),
                all_entries_certified=False,certified_candidates=0,proposed_source_binary_changes=0)
    report.update(source=str(source),source_sha256=actual,engine_contract=job['contract'],seconds=time.monotonic()-began,CPU_costs_imported=False,integration_approved=False)
    data=json.dumps(report,sort_keys=True).encode();record=Store(O/'cache/cas').publish(data)
    (root/'result.json').write_text(json.dumps(dict(report,cache_object=record),indent=2));print('SCAN',actual[:12],report['status'],report.get('division_discoveries',0),report.get('permutation_discoveries',0),flush=True)
if __name__=='__main__':run(sys.argv[1])
