"""Read-only source and reference discovery; byte hits are not reachability proofs."""
import json
from perf_storage_v59 import R,sha
from portable_arithmetic_proofs_v56 import dependency

def main():
    p=dependency('pefile').PE(str(R/'reports/performance-v64/callers/crypt32.dll'))
    c=dependency('capstone');d=c.Cs(c.CS_ARCH_X86,c.CS_MODE_32);d.detail=True
    rows=[];calls=[];refs=[];base=p.OPTIONAL_HEADER.ImageBase
    for sec in p.sections:
        if not sec.Characteristics&0x20000000:continue
        # Linear decoding is explicitly a discovery index, never a code certificate.
        d.skipdata=True
        for i in d.disasm(sec.get_data(),sec.VirtualAddress):
            if i.id==0:continue
            for o in i.operands:
                if o.type==c.x86.X86_OP_IMM and o.imm in [0xd55c,0xd55e]:calls.append(dict(RVA=i.address,assembly=i.mnemonic+' '+i.op_str))
            if 0xd530<=i.address<0xd5b0:rows.append(dict(RVA=i.address,bytes=i.bytes.hex(),assembly=i.mnemonic+' '+i.op_str))
    for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]):
        for entry in block.entries:
            if entry.type==3:
                target=int.from_bytes(p.get_data(entry.rva,4),'little')-base
                if 0xd55c<=target<0xd580:refs.append(dict(RVA=entry.rva,target=target))
    call_contexts=[]
    d.skipdata=False
    for x in calls:
        at=x['RVA'];raw=p.get_data(max(0,at-32),75)
        call_contexts.append(dict(call=x,linear_context=[dict(RVA=i.address,assembly=i.mnemonic+' '+i.op_str) for i in d.disasm(raw,at-32)]))
    out=R/'reports/performance-v64/crypt-contracts';out.mkdir(exist_ok=True)
    result=dict(SHA256=sha(R/'reports/performance-v64/callers/crypt32.dll'),function=rows,direct_reference_hints=calls,relocated_function_pointers=refs,contexts=call_contexts)
    (out/'discovery.json').write_text(json.dumps(result,indent=2))
    print(json.dumps(result,indent=2))

if __name__=='__main__':main()
