import json
from pathlib import Path
from portable_division_audit_v57 import graphs
from ssa_division_v57x import analyze
R=Path(__file__).resolve().parent;O=R/'reports/performance-v57/extension'
p=R/'installer-v43/user/0a364d7b6b034594-kernel32.dll';gs,_=graphs(p);g=gs[0]
rows=[]
for at in [317712,317719,317730,317732,317735]:
    meta,states=analyze(g,32,targets=[at]);i=g['ins'].get(at)
    rows.append(dict(at=at,instruction=None if i is None else i.mnemonic+' '+i.op_str,root=at in g['roots'],meta=meta,before=states.get(at),after=states.get((at,'after'))))
(O/'combined-SSA-diagnosis.json').write_text(json.dumps(rows,indent=2));print([(r['at'],r['instruction'],r['root'],bool(r['before'])) for r in rows])
