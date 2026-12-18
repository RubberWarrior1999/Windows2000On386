"""Versioned heterogeneous experimental infrastructure; no binary write API."""
from pathlib import Path
import sys,json,hashlib,subprocess
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]/'server2003-heterogeneous-v27'

def verify():
    manifest=json.loads((HERE/'manifest.json').read_text())
    for name,digest in manifest['sources'].items():
        if hashlib.sha256((ROOT/name).read_bytes()).hexdigest()!=digest:raise ValueError('Shared implementation changed; validation and manifest refresh required')
    return manifest

def call(operation,**payload):
    manifest=verify()
    if operation=='run':
        run=Path(payload['run']).resolve()
        if not run.is_relative_to(HERE.parent.resolve()):raise ValueError('Checkpoint must belong to this project')
        payload['run']=str(run)
    result=subprocess.run([sys.executable,str(ROOT/'bridge.py')],input=json.dumps(dict(operation=operation,project=manifest['project'],**payload)),capture_output=True,text=True,creationflags=0x08000000,check=True)
    return json.loads(result.stdout)

def run(windows,checkpoint,**resources):
    return call('run',windows=windows,run=str(checkpoint),resources=resources)

def pareto(rows):return call('pareto',rows=rows)
