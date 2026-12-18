"""Measured storage checkpoint; distinguish sampled peaks from hard bounds."""
import json
import shutil
import time
from v67_common import OUT, R, inventory


def main():
    baseline = json.loads((OUT/'storage-baseline-cluster-rounded.json').read_text())
    rows = inventory()
    allocated=sum(v['allocated'] for v in rows.values())
    current=dict(unix=time.time(),reason='storage report checkpoint',free_bytes=shutil.disk_usage(R).free,
                 accounting_schema=2,baseline_file=str(OUT/'storage-baseline-cluster-rounded.json'),
                 allocated_bytes=allocated,net_growth_bytes=allocated-baseline['allocated_bytes'])
    with (OUT/'storage-samples.jsonl').open('a') as f:
        f.write(json.dumps(current)+'\n')
    history = [json.loads(line) for line in (OUT/'storage-samples.jsonl').read_text().splitlines() if line.strip()]
    full = [r for r in history if 'net_growth_bytes' in r]
    new = [dict(path=p, **v) for p, v in rows.items() if p not in baseline['files']]
    result = dict(
        status='INTERMEDIATE_MEASURED_CHECKPOINT',
        initial_free_bytes=baseline['free_bytes'],
        current_free_bytes=current['free_bytes'],
        lowest_sampled_global_free_bytes=min(r['free_bytes'] for r in history),
        baseline_project_allocated_bytes=baseline['allocated_bytes'],
        current_project_allocated_bytes=current['allocated_bytes'],
        current_net_growth_bytes=current['net_growth_bytes'],
        peak_sampled_project_net_growth_bytes=max(r['net_growth_bytes'] for r in full),
        peak_is_sampled_not_continuous=True,
        disk_capture_policy='One reused sparse/compressed RAW, compressed RAM roundtrip checks and CAS objects; no extra full RAW',
        global_free_changes_include_other_projects=True,
        largest_new_files=sorted(new, key=lambda r:r['allocated'], reverse=True)[:20],
        growth_limit_bytes=10_000_000_000,
        operating_free_reserve_bytes=25_000_000_000,
    )
    (OUT/'storage-current-report.json').write_text(json.dumps(result, indent=2))
    print(json.dumps({k:v for k,v in result.items() if k!='largest_new_files'}, indent=2))
    return result


if __name__=='__main__':
    main()
