"""Source-bound ingress/caller and fetch-footprint audit for one window."""
import collections,struct
from v66_common import *
import arithmetic365_v66 as A
from seven_decisions_v66 import local_function

def audit(A,start,end,stem):
    size=len(A.OLD);storage();assert sha(A.SOURCE)==A.SOURCE_SHA;pe=A.D.pefile.PE(str(A.SOURCE));cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    exports={e.address:e.name.decode(errors='replace') if e.name else '#'+str(e.ordinal) for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if not e.forwarder}
    all_instructions={};edges=[];indirect=[];queue=list(exports)+[pe.OPTIONAL_HEADER.AddressOfEntryPoint]
    roots=set(queue);pending=[]
    while queue:
        pc=queue.pop()
        while pc not in all_instructions:
            sec=pe.get_section_by_rva(pc)
            if sec is None or not sec.Characteristics&0x20000000:break
            ins=next(md.disasm(pe.get_data(pc,15),pc,count=1),None)
            if ins is None:pending.append(dict(at=pc,reason='undecodable'));break
            all_instructions[pc]=ins
            if ins.group(cs.CS_GRP_CALL) or ins.group(cs.CS_GRP_JUMP):
                kind='call' if ins.group(cs.CS_GRP_CALL) else 'jump'
                if ins.operands[0].type==cs.x86.X86_OP_IMM:
                    target=ins.operands[0].imm;edges.append(dict(source=pc,target=target,kind=kind));queue.append(target)
                else:indirect.append(dict(source=pc,assembly=ins.mnemonic+' '+ins.op_str,kind=kind))
                if kind=='jump' and ins.mnemonic=='jmp':break
            if ins.group(cs.CS_GRP_RET) or ins.mnemonic in ('int3','hlt','ud2','iretd'):break
            pc+=ins.size
    entries=set(exports)|{e['target'] for e in edges if e['kind']=='call'};function=local_function(pe,md,cs,start,entries);assert A.RVA in function['instructions']
    targets=[e for e in edges if start<=e['target']<end];interior=[e for e in targets if A.RVA<e['target']<A.RVA+size];callers=[e for e in edges if e['kind']=='call' and e['target']==start]
    # Direct callers are themselves bounded from an observed call/export root.
    caller_scopes=[]
    for call in callers:
        candidates=[]
        for root in sorted((p for p in entries if 0<=call['source']-p<8192),reverse=True)[:16]:
            body=local_function(pe,md,cs,root,entries)
            if call['source'] in body['instructions']:candidates.append(body)
        body=min(candidates,key=lambda b:len(b['instructions'])) if candidates else None
        caller_scopes.append(dict(call=call,function_start=body['start'] if body else None,export=exports.get(body['start']) if body else None,indirect=body['indirect'] if body else None))
    relocations=[]
    for block in pe.DIRECTORY_ENTRY_BASERELOC:
        for entry in block.entries:
            if entry.type!=3:continue
            target=struct.unpack('<I',pe.get_data(entry.rva,4))[0]-pe.OPTIONAL_HEADER.ImageBase
            if start<=target<end:relocations.append(dict(field_RVA=entry.rva,target_RVA=target))
    raw=A.SOURCE.read_bytes();literal=[]
    for target in range(A.RVA,A.RVA+size):
        for kind,value in [('VA',target+pe.OPTIONAL_HEADER.ImageBase),('RVA',target)]:
            needle=struct.pack('<I',value);at=raw.find(needle)
            while at>=0:literal.append(dict(file_offset=at,target_RVA=target,kind=kind));at=raw.find(needle,at+1)
    observers=[]
    for pc,ins in all_instructions.items():
        if ins.mnemonic=='lea':continue
        for op in ins.operands:
            if op.type==cs.x86.X86_OP_MEM and not op.mem.base and not op.mem.index:
                target=(op.mem.disp&0xffffffff)-pe.OPTIONAL_HEADER.ImageBase
                if target<A.RVA+size and target+op.size>A.RVA:observers.append(dict(RVA=pc,assembly=ins.mnemonic+' '+ins.op_str))
    # An instruction-fault can only be induced on this single page. Every
    # changed byte lies on it; all original suffix entry addresses remain.
    pages_old=sorted({i.address//4096 for i in A.decode(A.OLD)[1]}|{(i.address+i.size-1)//4096 for i in A.decode(A.OLD)[1]})
    pages_new=sorted({i.address//4096 for i in A.decode(A.NEW)[1]}|{(i.address+i.size-1)//4096 for i in A.decode(A.NEW)[1]})
    assert pages_old==pages_new==[A.RVA//4096]
    record=dict(source=str(A.SOURCE),source_sha256=A.SOURCE_SHA,function=function,function_end_observed=end,callers=caller_scopes,edges_to_function=targets,known_window_interior_entries=interior,relocated_function_pointers=relocations,window_pointer_byte_matches=literal,known_absolute_readers=observers,decoded_from_export_roots=len(all_instructions),unresolved_indirect=len(indirect),decode_failures=pending,whole_module_indirect_records=indirect,old_fetch_pages=pages_old,new_fetch_pages=pages_new,fetch_proof_scope='Same static architectural byte/page footprint. Does not prove residency cannot change asynchronously or exclusion of an external code observer.',source_public_API_admitted=False,open=['Computed code readers or ingress not closed by this bounded static analysis','Actual source image load and API exercise','Windows exception/recovery and lifetime applicable to the modified page'])
    save(f'arithmetic/{stem}-context.json',record)
    print('Function',hex(start),'callers',caller_scopes,'interior',interior,'relocations',relocations,'instructions',len(function['instructions']),flush=True)
    return record

def main():audit(A,0x3c069,0x3c179,'365')

if __name__=='__main__':main()
