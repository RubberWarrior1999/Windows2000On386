"""Record observed runtime status without converting a partial boot into success."""
from pathlib import Path
import json,sys
R=Path(__file__).resolve().parent;N=int(sys.argv[1]);pid=int(sys.argv[2]);stage=sys.argv[3]
path=R/f'reports/iteration{N}-vm.json';m=json.loads(path.read_text());m.update(pid=pid,boot_observed=True,observed_stage=stage,installation_complete=False,installed_boot_validated=False)
if stage=='starting-windows':m['kernel_shim_executed']=True
path.write_text(json.dumps(m,indent=2));print('Observed status saved:',stage)
