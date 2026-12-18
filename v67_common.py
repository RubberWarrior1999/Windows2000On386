"""v67 paths and physical storage accounting. v66 is immutable input."""
import ctypes as C,json,os,shutil,time
from pathlib import Path
from functools import lru_cache
from perf_storage_v59 import R,OUT as STORE,sha,allocation

OUT=R/'reports/performance-v67'
OUT.mkdir(exist_ok=True)
BASE=STORE/'windows/v65r2-consumer-b2/vm'
WORK=STORE/'windows/v67-working/vm'
REFERENCE_SHA='e0a86bbe1288b3390dfa2e2fed4c5ae6fdddb1cfc93343896f6f8d1caa2b148c'
MANIFEST=STORE/'v66-timer200-native-recovery-final-disk-CAS.json'
ARCHIVE=R/'reports/performance-v66/slot-archives/v66-timer200-native-recovery-final.json'
RESERVE=25_000_000_000
GROWTH=10_000_000_000

@lru_cache(None)
def allocation_unit():
    k=C.WinDLL('kernel32');spc=C.c_uint32();bps=C.c_uint32();free=C.c_uint32();total=C.c_uint32()
    assert k.GetDiskFreeSpaceW(C.c_wchar_p(R.anchor),C.byref(spc),C.byref(bps),C.byref(free),C.byref(total))
    return spc.value*bps.value

def allocated(p,stat):
    # Query sparse/compressed files; ordinary files use the FS allocation unit.
    cluster=allocation_unit()
    size=allocation(p) if stat.st_file_attributes&(0x200|0x800) else stat.st_size
    return ((size+cluster-1)//cluster)*cluster

def inventory():
    result={}
    for root in [OUT,WORK.parent,STORE/'storage/objects']:
        if not root.exists():continue
        for directory,_,names in os.walk(root):
            for name in names:
                p=Path(directory)/name
                try:
                    stat=p.stat();result[str(p.relative_to(R))]=dict(bytes=stat.st_size,allocated=allocated(p,stat))
                except FileNotFoundError:continue
    for p in R.glob('*v67*'):
        if p.is_file():
            stat=p.stat();result[str(p.relative_to(R))]=dict(bytes=stat.st_size,allocated=allocated(p,stat))
    return result

def sample(reason,full=False):
    row=dict(unix=time.time(),reason=reason,free_bytes=shutil.disk_usage(R).free)
    if full:
        rows=inventory();basepath=OUT/'storage-baseline-cluster-rounded.json';base=json.loads((basepath if basepath.exists() else OUT/'storage-baseline.json').read_text())
        row.update(accounting_schema=2,baseline_file=str(basepath),allocated_bytes=sum(v['allocated'] for v in rows.values()),net_growth_bytes=sum(v['allocated'] for v in rows.values())-base['allocated_bytes'],largest_files=sorted([dict(path=p,**v) for p,v in rows.items()],key=lambda r:r['allocated'],reverse=True)[:15])
    with (OUT/'storage-samples.jsonl').open('a') as f:f.write(json.dumps(row)+'\n')
    return row

def initialize_storage():
    p=OUT/'storage-baseline.json'
    if not p.exists():
        rows=inventory();p.write_text(json.dumps(dict(unix=time.time(),free_bytes=shutil.disk_usage(R).free,allocated_bytes=sum(v['allocated'] for v in rows.values()),files=rows,scope='v67 outputs, one working slot, shared CAS growth and v67 scripts; v66 and historical references read-only',growth_limit_bytes=GROWTH,minimum_free_bytes=RESERVE),indent=2))
    normalized=OUT/'storage-baseline-cluster-rounded.json'
    if not normalized.exists():
        record=json.loads(p.read_text());record['original_accounting_source']=str(p);record['allocation_unit_bytes']=allocation_unit();unit=allocation_unit()
        for row in record['files'].values():row['allocated']=((row['allocated']+unit-1)//unit)*unit
        record['allocated_bytes']=sum(row['allocated'] for row in record['files'].values());record['method']='Allocation-unit ceiling per file; sparse/compressed files use GetCompressedFileSize; original measurements retained separately';normalized.write_text(json.dumps(record,indent=2))

def admit(planned_bytes):
    initialize_storage();r=sample('admission',True)
    assert r['free_bytes']-planned_bytes>=RESERVE,'KEEP_25GB_FREE'
    assert r['net_growth_bytes']+planned_bytes<=GROWTH,'V67_NET_GROWTH_LIMIT_10GB'
    return r
