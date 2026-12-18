"""Read-only PE32 known-root CFG constant audit, usable in other projects."""
import argparse,collections,hashlib,json
from pathlib import Path
from portable_arithmetic_proofs_v56 import dependency
import arithmetic_knownbits_v56 as k

def run(path,output):
    pefile=dependency('pefile');cs=dependency('capstone');raw=Path(path).read_bytes();digest=hashlib.sha256(raw).hexdigest()
    p=pefile.PE(data=raw);assert p.OPTIONAL_HEADER.Magic==0x10b,'Only PE32 adapters; do not apply32-bit proofs to x64'
    mapped=p.get_memory_mapped_image();regions=[(sec.VirtualAddress,sec.VirtualAddress+min(sec.Misc_VirtualSize or sec.SizeOfRawData,sec.SizeOfRawData)) for sec in p.sections if sec.Characteristics&0x20000000]
    roots={p.OPTIONAL_HEADER.AddressOfEntryPoint}|{e.address for e in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if not e.forwarder}
    forbidden=[(dd.VirtualAddress,dd.VirtualAddress+dd.Size) for dd in p.OPTIONAL_HEADER.DATA_DIRECTORY if dd.VirtualAddress and dd.Size]
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True;todo=list(roots);ins={};ambiguous=set();owners={};unresolved=[]
    def branch(i):return i.operands[0].imm if len(i.operands)==1 and i.operands[0].type==2 else None
    while todo:
        at=todo.pop()
        if at in ins or not any(lo<=at<hi for lo,hi in regions) or any(lo<=at<hi for lo,hi in forbidden):continue
        i=next(md.disasm(mapped[at:at+15],at,count=1),None)
        if not i or any(lo<at+i.size and at<hi for lo,hi in forbidden):continue
        ins[at]=i
        for byte in range(at,at+i.size):
            if byte in owners and owners[byte]!=at:ambiguous.update([at,owners[byte]])
            owners[byte]=at
        if i.mnemonic in ['ret','retf','iretd','iret','ud2','hlt','int3','int']:continue
        if i.mnemonic.startswith(('j','call','loop')):
            target=branch(i)
            if target is not None:
                todo.append(target)
                if i.mnemonic.startswith('call'):roots.add(target)
            elif i.mnemonic=='jmp':unresolved.append(at)
        if i.mnemonic!='jmp':todo.append(at+i.size)
    leaders=set(roots)
    for at,i in ins.items():
        if i.mnemonic.startswith(('j','call','loop')):
            leaders.add(at+i.size);target=branch(i)
            if target is not None:leaders.add(target)
    blocks={};chunk=[]
    for at,i in sorted(ins.items()):
        if chunk and (at in leaders or at!=chunk[-1].address+chunk[-1].size):blocks[chunk[0].address]=chunk;chunk=[]
        chunk.append(i)
        if i.mnemonic.startswith(('j','call','loop','ret')) or i.mnemonic in ['iretd','iret','ud2','hlt','int3','int']:
            blocks[chunk[0].address]=chunk;chunk=[]
    if chunk:blocks[chunk[0].address]=chunk
    successors={}
    for pc,chunk in blocks.items():
        i=chunk[-1];out=[]
        if not i.mnemonic.startswith('ret') and i.mnemonic not in ['iretd','iret','ud2','hlt','int3','int']:
            if i.mnemonic.startswith(('j','loop')) and branch(i) is not None:out.append(branch(i))
            if i.mnemonic!='jmp':out.append(i.address+i.size)
        successors[pc]=[x for x in out if x in blocks]
    incoming,fixed=k.solve_blocks(blocks,successors,roots);rows=[];count=collections.Counter()
    for pc,chunk in blocks.items():
        if pc not in incoming:continue
        state=incoming[pc]
        for i in chunk:
            product=k.multiplication(i,state)
            if product:
                count[i.mnemonic]+=1
                if product['resolved']:rows.append(dict(rva=i.address,file_offset=p.get_offset_from_rva(i.address),assembly=i.mnemonic+' '+i.op_str,
                    bytes=bytes(i.bytes).hex(),product=product,ambiguous=i.address in ambiguous,
                    admission='DISCOVERY_ONLY: flag liveness, relocations, all entries, CPU probe purpose, memory/exceptions and costs require local proofs'))
            state=k.transfer(i,state)
    result=dict(status='PASS_READ_ONLY_DISCOVERY' if fixed['complete'] else 'BUDGET_EXHAUSTED_NO_ADMISSION',project=str(Path.cwd()),binary=str(Path(path).resolve()),sha256=digest,
        rooted_instructions=len(ins),multiply_counts=dict(count),constant_candidates=rows,fixed_point=fixed,
        unknown_indirect_jumps=len(unresolved),no_linear_code_authority_claim=True,all_entry_closure=False,
        target_offsets_not_inherited_from_other_OS=True,ISO_changes=0,production_approved=0)
    output=Path(output);output.parent.mkdir(parents=True,exist_ok=True);output.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print('PORTABLE CFG AUDIT',len(ins),'instructions;',len(rows),'constant multiplies',flush=True);return result

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('binary',type=Path);parser.add_argument('--output',type=Path,required=True);args=parser.parse_args();run(args.binary,args.output)
