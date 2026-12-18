"""Physical-space budget for this session; protected media are never removed."""
import json
import os
from pathlib import Path
import shutil
import time
from perf_storage_v59 import R,allocation

OUT=R/'reports/performance-v66'
OUT.mkdir(exist_ok=True)
RELAXED=OUT/'storage-user-supervision.json'
_periodic_cache=None


def inventory():
    rows={}
    roots=[OUT,R/'reports/performance-v65',R/'reports/performance-v59/storage/objects']
    roots.extend((R/'reports/performance-v59/windows').glob('v65r*-consumer-b*'))
    for p in R.iterdir():
        if p.is_file():
            size=p.stat().st_size
            rows[str(p.relative_to(R))]=dict(bytes=size,allocated_or_upper_bound=allocation(p) if size>=16<<20 else ((size+4095)//4096)*4096)
    walks=(item for scope in roots if scope.exists() for item in os.walk(scope))
    for root,dirs,files in walks:
        dirs[:]=[d for d in dirs if d not in ['.git','__pycache__']]
        for name in files:
            p=Path(root)/name
            try:
                size=p.stat().st_size
                physical=allocation(p) if size>=16<<20 else ((size+4095)//4096)*4096
                rows[str(p.relative_to(R))]=dict(bytes=size,allocated_or_upper_bound=physical)
            except OSError:continue
    return rows


def initialize():
    path=OUT/'storage-working-baseline.json'
    if path.exists():return json.loads(path.read_text())
    old=OUT/'storage-baseline.json'
    if old.exists():
        record=json.loads(old.read_text());selected={}
        for p,value in record['files'].items():
            normalized=p.replace('\\','/')
            if '/' not in normalized or normalized.startswith(('reports/performance-v66/',
                'reports/performance-v65/','reports/performance-v59/storage/objects/',
                'reports/performance-v59/windows/v65r')):selected[p]=value
        record.update(files=selected,allocated_or_upper_bound=sum(x['allocated_or_upper_bound'] for x in selected.values()),
            scope='All session-writable output namespaces, CAS and reusable private slots; unchanged historical trees excluded from both sides',
            full_initial_inventory_path=str(old))
        path.write_text(json.dumps(record,indent=2));return record
    began=time.perf_counter();rows=inventory();record=dict(unix=time.time(),free_bytes=shutil.disk_usage(R).free,
        inventory_seconds=time.perf_counter()-began,files=rows,
        allocated_or_upper_bound=sum(x['allocated_or_upper_bound'] for x in rows.values()),
        small_file_allocations_conservatively_rounded_to_4KiB=True,
        large_file_allocations_measured_by_GetCompressedFileSizeW=True)
    path.write_text(json.dumps(record,indent=2));sample('baseline',record);return record


def sample(reason,baseline=None,full=False):
    global _periodic_cache
    periodic=reason=='VM running' or reason.startswith('waiting for native')
    if not full and periodic and RELAXED.exists() and _periodic_cache and time.time()-_periodic_cache['unix']<300:
        return dict(_periodic_cache,reason=reason,periodic_sample_reused_under_user_supervision=True)
    baseline=baseline or initialize()
    free=shutil.disk_usage(R).free
    row=dict(unix=time.time(),reason=reason,free_bytes=free,free_GB_decimal=free/1e9,
             other_projects_may_change_volume_free_space=True)
    if full:
        files=inventory();used=sum(x['allocated_or_upper_bound'] for x in files.values())
        row.update(project_allocated_or_upper_bound=used,
            project_net_growth_bytes=used-baseline['allocated_or_upper_bound'],
            largest_new_or_grown_files=sorted([dict(path=p,**v) for p,v in files.items()
                if p not in baseline['files'] or v['allocated_or_upper_bound']>baseline['files'][p]['allocated_or_upper_bound']],
                key=lambda x:x['allocated_or_upper_bound'],reverse=True)[:25])
    with (OUT/'storage-samples.jsonl').open('a') as stream:stream.write(json.dumps(row)+'\n')
    if periodic and not full:_periodic_cache=row
    return row


def admit(planned_bytes,kind='large'):
    row=sample('admit '+kind,full=True)
    assert row['free_bytes']-planned_bytes>=10_000_000_000,'MINIMUM_10GB_RESERVE'
    policy=json.loads(RELAXED.read_text()) if RELAXED.exists() else {}
    growth_limit=policy.get('growth_target_bytes',5_000_000_000)
    if not policy.get('growth_target_advisory',False):
        assert row['project_net_growth_bytes']+planned_bytes<=growth_limit,f'PROJECT_NET_GROWTH_LIMIT_{growth_limit}_BYTES'
    if kind=='large':assert row['free_bytes']>=35_000_000_000,'NO_NEW_LARGE_OUTPUTS_BELOW_35GB'
    else:assert row['free_bytes']>=25_000_000_000 or planned_bytes<=16<<20,'LOW_STORAGE_ANALYSIS_ONLY'
    return row


if __name__=='__main__':
    baseline=initialize();print(json.dumps(sample('manual',baseline,full=True),indent=2))
