"""Locally rebound v26 progressive search adapter; no inherited processor costs."""
import ast,functools,math,sys,time,hashlib,types
from pathlib import Path
from portable_arithmetic_proofs_v56 import dependency
R=Path(__file__).resolve().parent;O=R/'reports/performance-v57/extension';sys.path.insert(0,str(O/'infrastructure'))
from progressive_search import Search
from search_profiles import PROFILES
ks=dependency('keystone').Ks(dependency('keystone').KS_ARCH_X86,dependency('keystone').KS_MODE_32)
def asm(text):return bytes(ks.asm(text,0)[0])
# Freeze only the generic modular inverse/encoder functions. The source file
# is copied into our research artifacts; importing it would run foreign setup.
foreign=R.parent/'server2003-partial-superopt-v26/engine/hybrid_synthesis.py'
source=O/'infrastructure/hybrid_synthesis_v26_snapshot.py'
if not source.exists():
    raw=foreign.read_bytes()
    with source.open('xb') as output:output.write(raw)
tree=ast.parse(source.read_text())
for node in tree.body:
    if isinstance(node,ast.FunctionDef) and node.name in ['signed','inverse_coefficients','_encode']:
        exec(compile(ast.Module(body=[node],type_ignores=[]),str(source),'exec'),globals())
def advance(coefficient,source,destination,profile='fast',seconds=2):
    root=O/'search-checkpoints';root.mkdir(exist_ok=True)
    # The Search fingerprint must bind BOTH the local adapter and the frozen
    # extracted functions, rather than the foreign project's current file.
    identity=Path(__file__).read_bytes()+b'\n# frozen source\n'+source_snapshot()
    fingerprint=O/'infrastructure'/('affine-model-'+hashlib.sha256(identity).hexdigest()+'.txt')
    if not fingerprint.exists():
        with fingerprint.open('xb') as output:output.write(identity)
    module=types.SimpleNamespace(__file__=str(fingerprint),signed=signed,inverse_coefficients=inverse_coefficients,_encode=_encode)
    state=Search(root,coefficient,source,destination,module)
    try:
        metrics=state.advance(PROFILES[profile],time.monotonic()+seconds,512)
        return dict(profile=profile,metrics=metrics,proposals=[dict(x,raw=x['raw'].hex()) for x in state.proposals()],CPU_costs_imported=False)
    finally:state.close()

def source_snapshot():return (O/'infrastructure/hybrid_synthesis_v26_snapshot.py').read_bytes()
