"""Resource policy, not a performance or equivalence certificate."""
from dataclasses import dataclass, asdict
import os, ctypes

@dataclass(frozen=True)
class Profile:
    depth: int
    states: int
    beam: int
    candidates: int
    paths_per_value: int
    family_minimum: int
    family_quota: int
    solver_ms: int

PROFILES = {
    'fast': Profile(4,16000,256,128,4,2,32,1500),
    'expanded': Profile(6,128000,1024,512,8,4,128,5000),
    'intensive': Profile(8,512000,4096,2048,16,8,512,15000),
    'deep': Profile(12,2000000,8192,2048,32,16,1024,30000),
}
NAMES = tuple(PROFILES)

def memory():
    """Resident bytes of this process and currently available system RAM."""
    if os.name == 'nt':
        class MS(ctypes.Structure):
            _fields_=[('length',ctypes.c_ulong),('load',ctypes.c_ulong)]+[(n,ctypes.c_ulonglong) for n in ['total','available','page_total','page_available','virtual_total','virtual_available','extended']]
        m=MS();m.length=ctypes.sizeof(m);ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
        class PMC(ctypes.Structure):
            _fields_=[('cb',ctypes.c_ulong),('faults',ctypes.c_ulong)]+[(n,ctypes.c_size_t) for n in ['peak','rss','paged_peak','paged','nonpaged_peak','nonpaged','pagefile','pagefile_peak']]
        p=PMC();p.cb=ctypes.sizeof(p)
        ctypes.windll.psapi.GetProcessMemoryInfo(ctypes.c_void_p(-1),ctypes.byref(p),p.cb)
        return {'rss':p.rss,'peak':p.peak,'available':m.available,'total':m.total}
    return {'rss':0,'peak':0,'available':2**30,'total':2**30}

def workers(requested=None, memory_mb=2048):
    # One process needs an allowance of at least 256 MiB; leave half free RAM.
    capacity=max(1,min(memory_mb*2**20,memory()['available']//2)//(256*2**20))
    return max(1,min(requested or 4,os.cpu_count() or 1,capacity))

def priority(evidence, maximum='deep'):
    """Only a documented heuristic. Unknown frequency is never imputed."""
    score=0;reasons=[]
    for key,cutoff,points in [('executions_per_second',10000,2),('estimated_cycle_saving',10,1),('potential_bytes_saved',4,1)]:
        value=evidence.get(key)
        if value is not None and value>=cutoff:score+=points;reasons.append(key)
    if evidence.get('helper_distance') is not None and evidence.get('space_certificate') and evidence['helper_distance']<=128:
        score+=1;reasons.append('certified_helper_proximity')
    index=min(len(NAMES)-1,score,NAMES.index(maximum))
    return dict(profile=NAMES[index],score=score,reasons=reasons,frequency=evidence.get('executions_per_second'),estimated_only=True)

def manifest():return {k:asdict(v) for k,v in PROFILES.items()}

def configured(overrides=None):
    values=manifest()
    for name,fields in (overrides or {}).items():
        if name not in values:raise ValueError('Unknown search profile: '+name)
        if set(fields)-set(values[name]):raise ValueError('Unknown budget fields')
        values[name].update(fields)
    for fields in values.values():
        if any(type(v) is not int or v<1 for v in fields.values()):raise ValueError('Budgets must be positive integers')
    return {k:Profile(**v) for k,v in values.items()}
