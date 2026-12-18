"""Isolated static MSVCRT test component; compact only a closed pure routine.

This is a profile-locked laboratory payload, not an auto-selected installer or
production promotion. No prior ISO, strict DLL or user VM is modified.
"""
import inspect,json,struct
import validate_boolean_candidates_v45 as v
from lea_sequences_v53 import compare
R=v.R;O=R/'reports/maxperf-v54';DEST=R/'installer-v54-maxperf-lab'
def main():
    O.mkdir(exist_ok=True);DEST.mkdir(exist_ok=True)
    admission=json.loads((R/'reports/movzx-v47/admission.json').read_text());assert admission['status']=='PASS'
    source=v.Path(admission['source']);raw=source.read_bytes();assert v.d.sha(raw)==admission['source_sha256']
    p=v.d.pefile.PE(data=raw);ns=dict(v.__dict__);code=inspect.getsource(v.static_index).replace("and ' ' not in args","and ' ' not in args and ':' not in args")
    exec(compile(code,'v54-reference-index','exec'),ns);graph,bad,data,unknown,targets,relocs=ns['static_index'](p,admission['source_sha256'])
    owned={};todo=[0x40dc]
    while todo:
        at=todo.pop()
        if at in owned:continue
        n,op,args=graph[at];i=next(v.d.MD.disasm(p.get_data(at,n),at));owned[at]=i
        stack_argument=(at==0x40dc and i.mnemonic=='mov' and i.op_str=='dx, word ptr [esp + 4]')
        assert at not in bad and (stack_argument or op=='lea' or all(o.type!=v.d.X86_OP_MEM for o in i.operands)),'Unexpected memory/ambiguous instruction'
        if op.startswith('ret'):continue
        if op.startswith(('j','loop')):
            assert args.startswith('0x') and ':' not in args;todo.append(int(args,16))
            if op=='jmp':continue
        todo.append(at+n)
    assert len(owned)==49
    removed={0x4117,0x4146};start=0x4117;end=0x416e
    assert all(p.get_data(at,5)==bytes.fromhex('33c9668bca') for at in removed)
    moving=sorted(at for at in owned if start<=at<end)
    assert moving and max(owned[at].address+owned[at].size for at in moving)==end
    def mapped(at):
        if not start<=at<end:return at
        return at-sum(2 for r in removed if r<at)
    mapping={at:mapped(at) for at in owned}
    # Removed XOR entry now denotes the MOVZX which replaces its following
    # MOV, so direct entries to the old sequence start retain the same value.
    assert mapping[0x4117]==mapping[0x4119] and mapping[0x4146]==mapping[0x4148]
    for at in removed:
        old=p.get_data(at,11);assert old[:5].hex()=='33c9668bca'
        new=bytes.fromhex('0fb7ca')+old[5:]
        proof=compare(old,new,O/('local-%x.smt2'%at));assert proof['endpoint_proved']
    changed_starts={at for at in owned if mapping[at]!=at}
    refs=[]
    linear=v.d.Cs(v.d.CS_ARCH_X86,v.d.CS_MODE_32);linear.skipdata=True
    for sec in p.sections:
        if not sec.Characteristics&0x20000000:continue
        for at,n,op,args in linear.disasm_lite(sec.get_data(),sec.VirtualAddress):
            if op.startswith(('j','loop','call')) and args.startswith('0x') and all(c not in args for c in [',',' ',':']):
                target=int(args,16)
                if target in changed_starts and at not in owned:refs.append(dict(source=at,target=target))
    rawrefs=[]
    for at in changed_starts:
        for value,kind in [(at,'RVA'),(p.OPTIONAL_HEADER.ImageBase+at,'VA')]:
            token=struct.pack('<I',value);pos=raw.find(token)
            while pos>=0:rawrefs.append(dict(target=at,kind=kind,file_offset=pos));pos=raw.find(token,pos+1)
    # A raw DWORD equal to an RVA is not automatically an address. Require an
    # owning schema: these coincidences must be import-name bytes or the exact
    # immediate field of a rooted relative branch whose target is elsewhere.
    classified=[];unclosed=[]
    for hit in rawrefs:
        offset=hit['file_offset'];why=None
        for desc in getattr(p,'DIRECTORY_ENTRY_IMPORT',[]):
            for item in desc.imports:
                if not item.name or item.hint_name_table_rva is None:continue
                lo=p.get_offset_from_rva(item.hint_name_table_rva)+2;hi=lo+len(item.name)
                if lo<=offset<hi and offset+4<=hi+4 and all(b==0 for b in raw[hi:offset+4]):
                    why=dict(kind='IMPORT_ASCII_NAME_TAIL',name=item.name.decode(),name_file_offset=lo)
        at=p.get_rva_from_offset(offset)
        for pc in range(max(0,at-14),at+1):
            if pc not in graph:continue
            n,op,args=graph[pc]
            if not op.startswith(('j','call','loop')):continue
            i=next(v.d.MD.disasm(p.get_data(pc,n),pc))
            if i.imm_size==4 and pc+i.imm_offset==at and len(i.operands)==1 and i.operands[0].type==v.d.X86_OP_IMM:
                target=i.operands[0].imm
                if target not in changed_starts:why=dict(kind='ROOTED_RELATIVE_BRANCH_DISPLACEMENT',instruction_rva=pc,target_rva=target)
        if why:classified.append(dict(hit,semantic_owner=why))
        else:unclosed.append(hit)
    assert not refs and not unclosed,('Unclosed external/interior reference',refs,unclosed)
    assert not any(at<end and at+4>start for at in relocs)
    modified=bytearray(raw);patches=[];new_instructions=[]
    for at,i in sorted(owned.items()):
        if at in removed:continue
        dest=mapping[at];blob=bytes(i.bytes)
        if at in [0x4119,0x4148]:blob=bytes.fromhex('0fb7ca')
        if i.mnemonic.startswith(('j','loop')):
            target=int(i.op_str,16);target=mapping.get(target,target)
            if i.imm_size==1:
                delta=target-(dest+len(blob));assert -128<=delta<=127
                blob=blob[:i.imm_offset]+bytes([delta&255])+blob[i.imm_offset+1:]
            else:
                assert i.imm_size==4;delta=(target-(dest+len(blob)))&0xffffffff
                blob=blob[:i.imm_offset]+struct.pack('<I',delta)+blob[i.imm_offset+4:]
        off=p.get_offset_from_rva(dest);modified[off:off+len(blob)]=blob
        new_instructions.append(dict(old_rva=at,new_rva=dest,bytes=blob.hex(),old=bytes(i.bytes).hex()))
        if dest!=at or blob!=bytes(i.bytes):patches.append(dict(old_rva=at,new_rva=dest,before=bytes(i.bytes).hex(),after=blob.hex()))
    checksum=p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum');q=v.d.pefile.PE(data=bytes(modified));struct.pack_into('<I',modified,checksum,q.generate_checksum())
    payload=DEST/'msvcrt-maxperf-lab.dll';payload.write_bytes(modified);q=v.d.pefile.PE(data=bytes(modified))
    assert q.OPTIONAL_HEADER.AddressOfEntryPoint==p.OPTIONAL_HEADER.AddressOfEntryPoint
    assert {(x.name,x.ordinal,x.address,x.forwarder) for x in p.DIRECTORY_ENTRY_EXPORT.symbols}=={(x.name,x.ordinal,x.address,x.forwarder) for x in q.DIRECTORY_ENTRY_EXPORT.symbols}
    assert len(modified)==len(raw)
    v.dump(O/'component.json',dict(status='BUILT_LAB_ONLY_PENDING_TESTS',source=str(source),source_sha256=v.d.sha(raw),
        path=str(payload),sha256=v.d.sha(bytes(modified)),original_base=p.OPTIONAL_HEADER.ImageBase,
        function_entry_rva=0x40dc,function_owned_instructions=len(owned),new_owned_instructions=len(new_instructions),
        original_to_new_RVA={hex(k):hex(val) for k,val in mapping.items()},instructions=new_instructions,patches=patches,
        code_free_ranges=[dict(start=0x416a,end=0x416e,bytes=4,reason='After compacted RET; previous bytes retained but no admitted execution path enters.')],
        function_code_bytes_recovered=4,file_bytes_saved=0,added_file_bytes=0,new_NOP=0,new_jumps=0,new_per_operation_selectors=0,
        external_entry_RVAs_preserved=True,external_or_raw_changed_entry_references=refs+unclosed,
        raw_coincidences_classified=classified,relocations_moved=False,
        memory='Unchanged16-bit read of [ESP+4] at the original prolog, followed by register-only arithmetic and unchanged RET opcode/stack address. No extra data access, shared-memory operation or atomic instruction is introduced. RET PC moves and needs functional fault-resume validation.',
        profiles='Explicit laboratory profile manifests only; this statically changed DLL is not automatically installed or selected for arbitrary CPUs.',
        higher_CPU_path='Original source DLL retained for native-higher profile',ISO_changes=0,production_promoted=False))
    print('MAXPERF COMPONENT',payload,'4 code bytes recovered, no file growth',flush=True)
if __name__=='__main__':main()
