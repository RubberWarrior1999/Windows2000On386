"""Read-only binding: installed System32 CRT is not the historical private CRT."""
import json
from v67_common import *
from portable_arithmetic_proofs_v56 import dependency

def main():
    cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True;result=[]
    for label,digest in [('historical-private','10b7483ac554b79c81c1039332a846bbd3e2ecac742b4de41e1dee56db900ffc'),('installed-system32','0a94de325d750e80463ea40e2731177f0f192fd1d7ce5807b185bb34f62af3f3')]:
        path=R/'reports/strength-v42/exhaustive/binaries'/(digest+'.bin');assert sha(path)==digest;p=dependency('pefile').PE(str(path));base=p.OPTIONAL_HEADER.ImageBase;exports={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name};apis=[]
        for name in ['_controlfp','_control87']:
            rva=exports[name];instructions=[];calls=[]
            for i in md.disasm(p.get_data(rva,384),base+rva):
                instructions.append(dict(RVA=i.address-base,bytes=i.bytes.hex(),assembly=f'{i.mnemonic} {i.op_str}'))
                if i.mnemonic=='call' and i.operands[0].type==cs.x86.X86_OP_IMM:
                    target=i.operands[0].imm-base;calls.append(dict(RVA=target,bytes=p.get_data(target,192).hex(),assembly=[f'{j.address-base:08x}: {j.mnemonic} {j.op_str}' for j in md.disasm(p.get_data(target,192),base+target)]))
                if i.mnemonic.startswith('ret'):break
            apis.append(dict(name=name,RVA=rva,instructions=instructions,direct_calls=calls))
        result.append(dict(label=label,path=str(path),SHA256=digest,bytes=path.stat().st_size,ImageBase=base,APIs=apis))
    (OUT/'msvcrt/image-applicability.json').write_text(json.dumps(dict(images=result,historical_certificate_applies_to_System32=False,reason='Different image identity; rebind real helper and reprove before any system integration'),indent=2));print(json.dumps([dict(label=x['label'],bytes=x['bytes'],apis=[dict(name=a['name'],RVA=hex(a['RVA']),calls=[hex(c['RVA']) for c in a['direct_calls']]) for a in x['APIs']]) for x in result]),flush=True)

if __name__=='__main__':main()
