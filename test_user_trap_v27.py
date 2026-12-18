"""Run existing user #UD/IRETD cases from an exact, verified v27 trap vector.

Does not read a historical/live VM RAM snapshot. The vector RVA is independently
checked against the native trap prologue of the exact kernel under test.
"""
from pathlib import Path
import sys,json
R=Path(__file__).resolve().parent
source=(R/'test_indirect_native_trap.py').read_text()
sys.argv=[str(R/'test_indirect_native_trap.py'),'--iteration=27']
g={'__file__':str(R/'test_indirect_native_trap.py')}
exec(compile(source.split('ram=(R/')[0],'native-user-setup','exec'),g)
g['entry']=g['BASE']+0x66480
assert g['p'].get_data(0x66480,10)==bytes.fromhex('f7442408000002000f84')
exec(compile(source[source.index("items=[x for x in m['items']"):],'native-user-trap-cases','exec'),g)
path=R/'reports/iteration27-indirect-native-trap-tests.json'
report=json.loads(path.read_text());report['vector_source']='Exact v27 kernel static trap entry/prologue; no historical or live RAM capture'
path.write_text(json.dumps(report,indent=2)+'\n')
print('User-mode real #UD / IRETD cases',len(g['rows']),'PASS',flush=True)
