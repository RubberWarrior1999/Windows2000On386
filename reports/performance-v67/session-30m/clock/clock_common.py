"""Helpers for the W2K 30-minute timing study. Inputs are opened read-only."""
from pathlib import Path
import json, hashlib, sys
OUT=Path(__file__).resolve().parent
ROOT=OUT.parents[3]
assert (ROOT/'portable_arithmetic_proofs_v56.py').exists()
sys.path.insert(0,str(ROOT))
sys.dont_write_bytecode=True
from portable_arithmetic_proofs_v56 import dependency
REPORT=ROOT/'reports'
ACTIVE=REPORT/'performance-v62'/'active'
V67=REPORT/'performance-v67'
SOURCES={}
def sha(raw): return hashlib.sha256(raw).hexdigest()
def read(path):
    data=path.read_bytes()
    SOURCES[path.relative_to(ROOT.parent).as_posix()]=sha(data)
    return data
def load(path):return json.loads(read(path))
def save(name,body):
    data=(json.dumps(body,ensure_ascii=False,indent=2)+'\n').encode('utf-8')
    dest=OUT/name
    if dest.exists():
        assert dest.read_bytes()==data,('Changed result, use a fresh copy of the scripts directory',dest)
    else:dest.write_bytes(data)
    assert sha(dest.read_bytes())==sha(data)
    return sha(data)
def image(name,reference=None):
    raw=read(ACTIVE/name)
    if reference: assert sha(raw)==reference,(name,sha(raw))
    return dependency('pefile').PE(data=raw,fast_load=False)
def export(pe,name):
    return next(s.address for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if s.name==name.encode())
def qpc_images():
    k=image('kernel32.dll','a910aad800e041dd4f25f5838db57de674b4ef449eac79c1b513fe28a0a50ce6')
    nt=image('ntdll.dll','6ae6e14a32055a951e687afbf55478da3c8cb9ced95850186132e6247b898e5f')
    assert export(k,'QueryPerformanceCounter')==0x24623 and export(k,'QueryPerformanceFrequency')==0x24661
    assert export(nt,'NtQueryPerformanceCounter')==0x896c
    assert k.OPTIONAL_HEADER.ImageBase==0x7c570000 and nt.OPTIONAL_HEADER.ImageBase==0x77f80000
    assert [(d.dll.lower(),i.name) for d in k.DIRECTORY_ENTRY_IMPORT for i in d.imports if i.address==0x7c571364]==[(b'ntdll.dll',b'NtQueryPerformanceCounter')]
    return k,nt
def proofset(stem):
    z=dependency('z3')
    rows=[]
    def goal(name,guards,difference,expected='unsat'):
        s=z.Solver()
        s.set(timeout=12000)
        s.add(*guards)
        domain=str(s.check())
        assert domain=='sat',(name,domain)
        s.add(difference)
        query=s.to_smt2().encode()
        path=OUT/(stem+'-'+name+'.smt2')
        if path.exists():assert path.read_bytes()==query
        else:path.write_bytes(query)
        outcome=str(s.check())
        entry=dict(name=name,domain=domain,status=outcome,query=path.name,SHA256=sha(query))
        if outcome=='sat':entry['witness']={str(d):str(s.model()[d])for d in sorted(s.model(),key=str)}
        if outcome=='unknown':entry['reason']=s.reason_unknown()
        rows.append(entry)
        print(name,outcome,flush=True)
        if expected!=outcome:
            save(stem+'-failed-'+name+'.json',rows)
            raise AssertionError((name,outcome))
    return z,rows,goal
