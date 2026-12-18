"""Validate the NT5 device-node tree using PDO back pointers and Unicode names."""
from pathlib import Path
import json,struct
from analyze_stop7b_ram import read
HERE=Path(__file__).resolve().parent
def u32(a):return struct.unpack('<I',read(a,4))[0]
def us(a):
    n,m,p=struct.unpack('<HHI',read(a,8));assert n%2==0 and n<=m<=2048
    return read(p,n).decode('utf-16le') if n else ''
drivers=json.loads((HERE/'driver-devices.json').read_text())['drivers']
port=next(x for x in drivers if x['name'].lower().endswith('\\sermouse'))
device=int(port['devices'][0]['address'],16)
lower=u32(u32(device+0xb0)+0x18)
node=u32(u32(lower+0xb0)+0x14)
while u32(node+8):node=u32(node+8)
rows=[];seen=set()
def visit(a,parent):
    assert a not in seen and len(seen)<512;seen.add(a)
    assert u32(a+8)==parent
    pdo=u32(a+0x24)
    if pdo:
        assert struct.unpack('<H',read(pdo,2))[0]==3
        assert u32(u32(pdo+0xb0)+0x14)==a
    row={'node':hex(a),'pdo':hex(pdo),'instance_path':us(a+0x40),
         'service':us(a+0x48),'flags':hex(u32(a+0x18)),
         'problem_candidate_at_0x20':u32(a+0x20),'resource_list':hex(u32(a+0x2c))}
    rows.append(row)
    child=u32(a+4)
    while child:
        visit(child,a);child=u32(child)
visit(node,0)
result={'layout_validation':'PDO backlinks, Unicode instance/service names and parent/child links verified',
        'problem_field_interpretation':'0x20 inferred from NT5 layout; compare before/after and exact kernel code',
        'nodes':rows}
(HERE/'device-nodes.json').write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps(result,indent=2))
