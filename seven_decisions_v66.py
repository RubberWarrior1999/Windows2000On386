"""Individual source/function/ingress decisions for the seven v65 priorities."""
import collections,struct
from v66_common import *
import direct_386_backend as D
def local_function(pe,md,cs,start,known_entries,budget=20000):
    queue=[start];known={};exits=[];indirect=[];calls=[]
    while queue and len(known)<budget:
        pc=queue.pop()
        while pc not in known and len(known)<budget:
            section=pe.get_section_by_rva(pc)
            if section is None or not section.Characteristics&0x20000000:exits.append(dict(at=pc,kind='outside-code'));break
            ins=next(md.disasm(pe.get_data(pc,15),pc,count=1),None)
            if ins is None:exits.append(dict(at=pc,kind='decode-failure'));break
            known[pc]=dict(size=ins.size,bytes=ins.bytes.hex(),assembly=ins.mnemonic+' '+ins.op_str)
            if ins.group(cs.CS_GRP_RET):exits.append(dict(at=pc,kind=ins.mnemonic));break
            if ins.group(cs.CS_GRP_CALL):calls.append(dict(at=pc,target=ins.operands[0].imm if ins.operands[0].type==cs.x86.X86_OP_IMM else None))
            if ins.group(cs.CS_GRP_JUMP):
                if ins.operands[0].type!=cs.x86.X86_OP_IMM:indirect.append(dict(at=pc,assembly=ins.mnemonic+' '+ins.op_str));break
                target=ins.operands[0].imm
                if target in known_entries and target!=start and ins.mnemonic=='jmp':exits.append(dict(at=pc,kind='possible-tail-call',target=target))
                else:queue.append(target)
                if ins.mnemonic=='jmp':break
            if ins.mnemonic in ('int3','hlt','ud2','iretd'):exits.append(dict(at=pc,kind=ins.mnemonic));break
            pc+=ins.size
    return dict(start=start,instructions=known,exits=exits,indirect=indirect,calls=calls,pending=queue,budget=budget,all_indirect_entries_closed=False)
def main():
    storage();cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True;selected=[r for r in read(V65/'acceptance/matrix.json')['rows'] if r.get('boundaries_seen')];rows=[];cache={}
    for row in selected:
        cert=read(row['source_certificate']);identity=cert['identity'];digest=identity['image_sha256'];rva=row['RVA'];size=row['old_bytes'];end=rva+size
        if digest not in cache:
            raw=Path(cert['path']).read_bytes();assert hashlib.sha256(raw).hexdigest()==digest;pe=D.pefile.PE(data=raw);cfg=read(V65/'acceptance/CFG'/f'{digest}.json');exports={e.address:e.name.decode(errors='replace') if e.name else 'ordinal-'+str(e.ordinal) for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if not e.forwarder} if hasattr(pe,'DIRECTORY_ENTRY_EXPORT') else {}
            entries=set(exports)|{e['target'] for e in cfg['edges'] if e['kind']=='call'};cache[digest]=(raw,pe,cfg,exports,entries)
        raw,pe,cfg,exports,entries=cache[digest];assert pe.get_data(rva,size).hex()==row['old'];candidates=[]
        for entry in sorted((p for p in entries if 0<=rva-p<=8192),reverse=True)[:12]:
            body=local_function(pe,md,cs,entry,entries)
            if rva in body['instructions']:candidates.append(body)
        function=min(candidates,key=lambda r:(len(r['instructions']),rva-r['start'])) if candidates else None
        pointer_refs=[]
        for block in getattr(pe,'DIRECTORY_ENTRY_BASERELOC',[]):
            for e in block.entries:
                if e.type!=3:continue
                data=pe.get_data(e.rva,4)
                if len(data)!=4:continue
                target=struct.unpack('<I',data)[0]-pe.OPTIONAL_HEADER.ImageBase
                if rva<=target<end:pointer_refs.append(dict(field_RVA=e.rva,target_RVA=target,interior=target!=rva))
        literals=[]
        for target in range(rva,end):
            for kind,value in [('VA',pe.OPTIONAL_HEADER.ImageBase+target),('RVA',target)]:
                needle=struct.pack('<I',value);at=raw.find(needle)
                while at>=0:literals.append(dict(file_offset=at,target_RVA=target,kind=kind));at=raw.find(needle,at+1)
        incoming=[e for e in cfg['edges'] if rva<e['target']<end and e['source'] not in [rva+i for i in (0,2,4)]]
        direct_observers=[]
        for pc,length in cfg['known'].items():
            ins=next(md.disasm(pe.get_data(int(pc),length),int(pc),count=1),None)
            if not ins:continue
            for op in ins.operands:
                if op.type==cs.x86.X86_OP_MEM and not op.mem.base and not op.mem.index:
                    target=(op.mem.disp&0xffffffff)-pe.OPTIONAL_HEADER.ImageBase
                    if target<end and target+op.size>rva:direct_observers.append(dict(RVA=ins.address,assembly=ins.mnemonic+' '+ins.op_str,target_RVA=target,width=op.size))
        evidence=dict(identity=identity,source_certificate_sha256=sha(row['source_certificate']),module=row['module'],RVA=rva,old=row['old'],new=row['new'],function_start=function['start'] if function else None,function_name=exports.get(function['start']) if function else None,function_scope='Bounded direct CFG from export/call root, not authoritative symbol extent',function_body=function,relocated_pointers=pointer_refs,absolute_or_RVA_byte_matches=literals,direct_internal_entries=incoming,known_absolute_code_observers=direct_observers,
            proved=['Source image/bytes exact','Existing full-GPR and flag endpoint theorem reused','No memory operands in the transformed window','Direct instruction boundaries observed'],
            speed_decision='REJECTED_FOR_486_SPEED',speed_basis='v65 measurements: approximately one-cycle penalty across DX2, DX4 and Am5x86; originals preferred absent a certified profitable space consumer',
            space_decision='BLOCKED',open=['All indirect entries, including computed pointers','Register-computed code readers/copies outside the bounded CFG','Instruction-fetch/layout exception contract','No certified space consumer with measured net benefit','Real Server2003 load/function/recovery validation'],
            nominal_reduction=size-row['new_bytes'],certified_bytes=0,assigned_bytes=0,reused_bytes=0,integration_certificate=None)
        rows.append(evidence);save('seven/'+digest+'-'+hex(rva)+'.json',evidence);print(row['module'],hex(rva),'function',hex(function['start']) if function else None,'speed rejected; space blocked',flush=True)
    save('seven/decisions.json',dict(rows=[{k:r[k] for k in ['module','RVA','identity','function_start','function_name','speed_decision','space_decision','nominal_reduction','open']} for r in rows],speed_rejected=len(rows),space_blocked=len(rows),admitted=0,certified_bytes=0))
    decision('seven-server','partial',['seven/decisions.json'],['No closed indirect/code-reader/fetch applicability contracts'],next_action='Prioritize profitable exact-length arithmetic instead of these 486-slower permutations')
if __name__=='__main__':main()
