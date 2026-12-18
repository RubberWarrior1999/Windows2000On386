"""Reuse real #UD/IRETD tests with the exact new kernel and native vector."""
from pathlib import Path
import sys,json
R=Path(__file__).resolve().parent
N=int(next((s.split('=')[1] for s in sys.argv if s.startswith('--iteration=')),'31'))
source=(R/'test_indirect_native_trap.py').read_text()
sys.argv=[str(R/'test_indirect_native_trap.py'),f'--iteration={N}']
g={'__file__':str(R/'test_indirect_native_trap.py')}
exec(compile(source.split('ram=(R/')[0],'native-user-setup','exec'),g)
g['entry']=g['BASE']+0x66480
assert g['p'].get_data(0x66480,10)==bytes.fromhex('f7442408000002000f84')
exec(compile(source[source.index("items=[x for x in m['items']"):],'native-user-trap-cases','exec'),g)
path=R/f'reports/iteration{N}-indirect-native-trap-tests.json'
report=json.loads(path.read_text());report['vector_source']='Exact current UP kernel native trap prologue; no historical/live RAM capture'
report['status']='PASS';report['kernel_sha256']=g['hashlib'].sha256(g['raw']).hexdigest()
path.write_text(json.dumps(report,indent=2)+'\n')
print('User-mode real #UD / IRETD',len(g['rows']),'PASS',flush=True)
