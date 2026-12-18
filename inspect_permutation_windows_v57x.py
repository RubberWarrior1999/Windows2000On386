import json
from pathlib import Path
from portable_arithmetic_proofs_v56 import dependency
R=Path(__file__).resolve().parent;pefile=dependency('pefile');cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
for report in (R/'reports/performance-v57/pilots').glob('*-permutations.json'):
    data=json.loads(report.read_text())
    if not data['candidates']:continue
    pe=pefile.PE(data['binary'],fast_load=True)
    for row in data['candidates']:
        print(report.name,hex(row['start']),row['dead_temporary'])
        for i in md.disasm(pe.get_data(row['start'],32),row['start']):print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
