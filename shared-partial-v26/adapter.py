"""Shared experimental register-only generator and progressive budget API."""
from pathlib import Path
import sys,json,hashlib,subprocess,importlib.util
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]/'server2003-partial-superopt-v26'
def verify():
    manifest=json.loads((HERE/'manifest.json').read_text())
    for name,digest in manifest['sources'].items():
        if hashlib.sha256((ROOT/name).read_bytes()).hexdigest()!=digest:raise ValueError('Shared source changed; refresh adapter manifest and repeat validation')
def call(operation,raw,mode,**extra):
    verify()
    p=subprocess.run([sys.executable,str(ROOT/'bridge.py')],input=json.dumps(dict(operation=operation,raw=raw.hex(),mode=mode,**extra)),text=True,capture_output=True,check=True)
    return json.loads(p.stdout)
def optimize(raw,mode=32,hardware_probe=False,relocations=(),fixups=(),**resources):
    if mode not in (16,32):raise ValueError('Only USE16/USE32, no long mode/RAX semantics')
    if hardware_probe or relocations or fixups:raise ValueError('Hardware probes/loader-modified constants need a separate proven contract')
    return call('optimize',raw,mode,resources=resources)
def proposals(raw,mode=32):
    if mode not in (16,32):raise ValueError('unsupported execution mode')
    return {bytes.fromhex(k):v for k,v in call('proposals',raw,mode).items()}
def budget(rows,profile='expanded',previous=()):
    verify();loaded={}
    for name in ['search_profiles','adaptive_budget']:
        unique='shared_v26_'+name;spec=importlib.util.spec_from_file_location(unique,ROOT/'shared'/(name+'.py'))
        module=importlib.util.module_from_spec(spec);sys.modules[unique]=module;spec.loader.exec_module(module);loaded[name]=module
    return loaded['adaptive_budget'].Admission(rows,loaded['search_profiles'].PROFILES[profile],previous)
