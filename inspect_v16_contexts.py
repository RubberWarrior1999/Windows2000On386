from pathlib import Path
import sys,json
R=Path(__file__).resolve().parent;sys.path.insert(0,str(R.parent/'xp486-cpuid/tools/python'))
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32);v=json.loads((R/'reports/iteration16-context-review.json').read_text())
inv={m['sha256']:m for m in json.loads((R/'reports/driver-audit-20261010T0940/inventory.json').read_text())['modules']};ps={};out=[]
for d in v['decisions']:
 if not ((d['accepted'] and not d['bytes'].startswith('f0')) or (d['reason']=='No independent instruction-boundary/context validation' and d['bytes'].startswith('f0'))):continue
 if d['sha256'] not in ps:ps[d['sha256']]=pefile.PE(inv[d['sha256']]['binary'])
 p=ps[d['sha256']];a=d['rva'];start=a-24
 seq=[dict(rva=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str) for i in md.disasm(p.get_data(start,45),start)]
 row=dict(status='NEW' if d['accepted'] else 'REMAIN',module=d['module'],rva=a,item=d['item'],before=p.get_data(a-32,32).hex(),context=seq)
 out.append(row)
 print(row['status'],row['module'],hex(a),d['item']['asm'],row['before'],[(hex(i['rva']),i['asm']) for i in seq],flush=True)
(R/'reports/iteration16-selected-contexts.json').write_text(json.dumps(out,indent=2))
