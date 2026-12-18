"""Closed helper compaction: byte predicates and real reintegration of tails.

Only compare ZF is used before a shared flag-defining AND. The whole helper
and caller are verified separately. No atomics or memory access is changed.
"""
import inspect,json,struct
from pathlib import Path
import constant_fold_v56 as f
from inspect_constant_sites_v56 import rooted_index
v=f.s.v;d=f.d;R=f.R;O=f.O/'compact'
COMPARES={0x4122:4,0x412e:8,0x413a:12}
DISPATCH={0x4128:(0x8496,0x849b,0x412e),0x4134:(0x84a0,0x84a5,0x413a),0x4140:(0x84aa,0x84af,0x4146)}

def own(p,graph):
    owned={};todo=[0x40dc]
    while todo:
        at=todo.pop()
        if at in owned:continue
        n,op,args=graph[at];i=next(d.MD.disasm(p.get_data(at,n),at));owned[at]=i
        assert at==0x40dc or op=='lea' or all(o.type!=d.X86_OP_MEM for o in i.operands),'Unexpected memory'
        if op.startswith('ret'):continue
        if op.startswith('j'):
            assert args.startswith('0x') and ':' not in args;todo.append(int(args,16))
            if op=='jmp':continue
        todo.append(at+n)
    return owned

def reference_closure(p,raw,graph,owned,changed):
    external=[];hits=[];unclosed=[];classified=[]
    linear=d.Cs(d.CS_ARCH_X86,d.CS_MODE_32);linear.skipdata=True
    for sec in p.sections:
        if not sec.Characteristics&0x20000000:continue
        for pc,n,op,args in linear.disasm_lite(sec.get_data(),sec.VirtualAddress):
            if op.startswith(('j','call','loop')) and args.startswith('0x') and all(c not in args for c in [',',' ',':']):
                if int(args,16) in changed and pc not in owned:external.append(dict(source=pc,target=int(args,16)))
    for target in changed:
        for number,kind in [(target,'RVA'),(p.OPTIONAL_HEADER.ImageBase+target,'VA')]:
            token=struct.pack('<I',number);offset=raw.find(token)
            while offset>=0:hits.append(dict(target=target,kind=kind,file_offset=offset));offset=raw.find(token,offset+1)
    for hit in hits:
        off=hit['file_offset'];why=None
        for desc in getattr(p,'DIRECTORY_ENTRY_IMPORT',[]):
            for item in desc.imports:
                if not item.name or item.hint_name_table_rva is None:continue
                lo=p.get_offset_from_rva(item.hint_name_table_rva)+2;hi=lo+len(item.name)
                if lo<=off<hi and off+4<=hi+4 and all(b==0 for b in raw[hi:off+4]):why=dict(kind='IMPORT_ASCII_NAME_TAIL',name=item.name.decode(),name_file_offset=lo)
        at=p.get_rva_from_offset(off)
        for pc in range(max(0,at-14),at+1):
            if pc not in graph:continue
            n,op,args=graph[pc]
            if not op.startswith(('j','call','loop')):continue
            i=next(d.MD.disasm(p.get_data(pc,n),pc))
            if i.imm_size==4 and pc+i.imm_offset==at and len(i.operands)==1 and i.operands[0].type==d.X86_OP_IMM and i.operands[0].imm not in changed:
                why=dict(kind='ROOTED_RELATIVE_BRANCH_DISPLACEMENT',instruction_rva=pc,target_rva=i.operands[0].imm)
        (classified if why else unclosed).append(dict(hit,semantic_owner=why) if why else hit)
    assert not external and not unclosed,('Unclosed entry/reference',external,unclosed)
    return dict(external_unclosed=external+unclosed,raw_coincidences_classified=classified)

def build_variant(source,inline):
    raw=Path(source['source']).read_bytes();assert d.sha(raw)==source['source_sha256'];p=d.pefile.PE(data=raw)
    graph,bad,metadata,unknown,targets,relocs=rooted_index(p,source['source_sha256']);owned=own(p,graph)
    assert len(owned)==49 and not any(pc in bad for pc in owned)
    removed={0x4117,0x4146};mapping={};atoms=[];cursor=0x4117
    def emit(old,blob,kind='literal',target=None):
        nonlocal cursor
        atoms.append(dict(old_rva=old,new_rva=cursor,raw=blob,kind=kind,target=target));cursor+=len(blob)
    for at,i in sorted(owned.items()):
        if not 0x4117<=at<0x416e:
            if at<0x4117:mapping[at]=at;atoms.append(dict(old_rva=at,new_rva=at,raw=bytes(i.bytes),kind='original',target=None))
            continue
        mapping[at]=cursor
        if at in removed:continue
        if at in COMPARES:emit(at,d.asm('cmp ch,'+str(COMPARES[at]),0))
        elif inline and at in DISPATCH:
            tail,jump,next_cmp=DISPATCH[at];emit(at,b'\x75\x00','short',next_cmp)
            mapping[tail]=cursor;emit(tail,bytes(owned[tail].bytes))
            if at!=0x4140:mapping[jump]=cursor;emit(jump,b'\xeb\x00','short',0x4146)
            else:mapping[jump]=cursor
        elif at in [0x4119,0x4148]:emit(at,bytes.fromhex('0fb7ca'))
        else:emit(at,bytes(i.bytes),'original')
    end_main=cursor
    for at,i in sorted(owned.items()):
        if at<0x416e:continue
        if inline and at<0x84b4:continue
        mapping[at]=at;atoms.append(dict(old_rva=at,new_rva=at,raw=bytes(i.bytes),kind='original',target=None))
    changed={at for at in owned if mapping.get(at,at)!=at}|removed
    if inline:changed.update(range(0x8496,0x84b4))
    closure=reference_closure(p,raw,graph,owned,changed)
    ranges=[(0x4117,0x416e)]+([(0x8496,0x84b4)] if inline else [])
    assert not any(lo<r+4 and r<hi for r in relocs for lo,hi in ranges)
    modified=bytearray(raw);emitted=[]
    for atom in atoms:
        blob=atom['raw'];at=atom['old_rva'];dest=atom['new_rva'];original=owned[at]
        if atom['kind']=='short':
            target=mapping[atom['target']];delta=target-(dest+2);assert -128<=delta<=127;blob=blob[:1]+bytes([delta&255])
        elif atom['kind']=='original' and original.mnemonic.startswith('j'):
            target=int(original.op_str,16);target=mapping.get(target,target);delta=target-(dest+len(blob));pos=original.imm_offset
            if original.imm_size==1:assert -128<=delta<=127;blob=blob[:pos]+bytes([delta&255])+blob[pos+1:]
            else:assert original.imm_size==4;blob=blob[:pos]+struct.pack('<I',delta&0xffffffff)+blob[pos+4:]
        offset=p.get_offset_from_rva(dest);modified[offset:offset+len(blob)]=blob
        emitted.append(dict(old_rva=at,new_rva=dest,old=bytes(original.bytes).hex(),bytes=blob.hex()))
    q=d.pefile.PE(data=bytes(modified));struct.pack_into('<I',modified,p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),q.generate_checksum())
    name='inline-tails' if inline else 'byte-compares';dest=O/name;dest.mkdir(parents=True,exist_ok=True);payload=dest/'msvcrt-lab.dll';payload.write_bytes(modified)
    q=d.pefile.PE(data=bytes(modified));new_owned={};todo=[0x40dc]
    while todo:
        at=todo.pop()
        if at in new_owned:continue
        i=next(d.MD.disasm(q.get_data(at,15),at));new_owned[at]=i
        if i.mnemonic.startswith('ret'):continue
        if i.mnemonic.startswith('j'):
            todo.append(int(i.op_str,16))
            if i.mnemonic=='jmp':continue
        todo.append(at+i.size)
    assert set(new_owned)=={x['new_rva'] for x in emitted}
    free=[dict(start=end_main,end=0x416e,bytes=0x416e-end_main,reason='After the compacted RET; no admitted function path enters')]
    if inline:free.append(dict(start=0x8496,end=0x84b4,bytes=30,reason='Three original OR/JMP tail blocks reintegrated into the main body; static entry/reference closure checked'))
    assert not any(lo['start']<=pc<lo['end'] for pc in new_owned for lo in free)
    assert q.OPTIONAL_HEADER.AddressOfEntryPoint==p.OPTIONAL_HEADER.AddressOfEntryPoint and len(modified)==len(raw)
    assert [(e.address,e.ordinal,e.name,e.forwarder) for e in q.DIRECTORY_ENTRY_EXPORT.symbols]==[(e.address,e.ordinal,e.name,e.forwarder) for e in p.DIRECTORY_ENTRY_EXPORT.symbols]
    report=dict(status='BUILT_LAB_COMPONENT_PENDING_VALIDATION',variant=name,source=source['source'],source_sha256=source['source_sha256'],path=str(payload),sha256=d.sha(modified),
        original_base=p.OPTIONAL_HEADER.ImageBase,function_entry_rva=0x40dc,function_owned_instructions=49,new_owned_instructions=len(new_owned),
        original_to_new_RVA={hex(a):hex(b) for a,b in mapping.items()},instructions=emitted,new_ret_rva=end_main-1,
        code_free_ranges=free,function_code_bytes_recovered=sum(x['bytes'] for x in free),file_bytes_saved=0,added_file_bytes=0,
        new_NOP=0,per_operation_CPU_selectors=0,tail_blocks_reintegrated=3 if inline else 0,
        original_tail_long_jumps_removed=3 if inline else 0,inline_short_jumps_added=2 if inline else 0,
        XADD_CMPXCHG_trampolines_eliminated=0,relocations_moved=False,reference_closure=closure,
        memory='Original16-bit stack argument and32-bit RET only; no new data read, write or atomic operation.',
        flag_obligation='Byte CMP preserves the dispatch ZF under the preceding MOVZX/AND; other intermediate flags are overwritten before observation.',
        production_promoted=False,ISO_changes=0)
    v.dump(dest/'component.json',report);print('V56 COMPACT',name,len(new_owned),'instructions;',report['function_code_bytes_recovered'],'code bytes',flush=True)

def main():
    O.mkdir(exist_ok=True)
    source=json.loads((R/'reports/maxperf-v54/component.json').read_text())
    for inline in [False,True]:build_variant(source,inline)

if __name__=='__main__':main()
