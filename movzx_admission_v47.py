"""Close the containing-function and exact-reference admission for one MOVZX site."""
import collections
import json
import struct
import validate_boolean_candidates_v45 as v

OUT=v.R/'reports/movzx-v47'


def main():
    OUT.mkdir(exist_ok=True)
    old=json.loads((v.R/'reports/movzx-boundary-v46/semantics.json').read_text())
    raw=v.Path(old['source']).read_bytes();assert v.d.sha(raw)==old['source_sha256']
    p=v.d.pefile.PE(data=raw);fw,bad,data,unknown,targets,relocs=v.static_index(p,old['source_sha256'])
    exports={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name and not e.forwarder}
    assert exports['_control87']==0x4186
    caller=next(v.d.MD.disasm(p.get_data(0x4194,5),0x4194))
    assert caller.mnemonic=='call' and caller.operands[0].imm==0x40dc
    root=0x40dc;todo=[root];seen=set();indirect=[];edges={}
    while todo:
        at=todo.pop()
        if at in seen:continue
        assert at in fw and at not in bad,('Unproved containing code',hex(at))
        seen.add(at);n,op,args=fw[at];nexts=[]
        if op.startswith(('ret','iret')):pass
        elif op.startswith(('j','loop')):
            try:target=int(args,16)
            except ValueError:indirect.append(dict(rva=at,op=op,args=args));continue
            nexts=[target]+([] if op=='jmp' else [at+n])
        elif op=='call':raise AssertionError('Containing routine unexpectedly calls another function')
        else:nexts=[at+n]
        edges[at]=nexts;todo.extend(nexts)
    assert not indirect and old['rva'] in seen
    ins=list(v.d.MD.disasm(bytes.fromhex(old['original']),old['rva']))
    interior={i.address for i in ins[1:]};references=[];coincidences=[]
    # Whole-file RVA and VA fields, at every byte alignment.
    for target in sorted(interior):
        for name,value in [('RVA',target),('VA',p.OPTIONAL_HEADER.ImageBase+target)]:
            needle=struct.pack('<I',value);start=0
            while True:
                offset=raw.find(needle,start)
                if offset<0:break
                start=offset+1
                try:at=p.get_rva_from_offset(offset)
                except Exception:raise AssertionError('Address literal in unmapped overlay')
                row=dict(kind=name,file_offset=offset,rva=at,target=target)
                covers=[pc for pc,(n,op,args) in fw.items() if pc<=at and pc+n>=at+4]
                if len(covers)!=1 or any(at<r+4 and at+4>r for r in relocs):references.append(row);continue
                i=next(v.d.MD.disasm(p.get_data(covers[0],15),covers[0]))
                exact_field=(i.imm_size==4 and i.address+i.imm_offset==at) or (i.disp_size==4 and i.address+i.disp_offset==at)
                if exact_field and not (i.group(v.d.CS_GRP_CALL) or i.group(v.d.CS_GRP_JUMP)):
                    references.append(row)
                else:coincidences.append(dict(**row,reason='Substring of rooted instruction, not an absolute address field',instruction_rva=i.address))
    assert not references,references
    assert not interior&targets
    predecessors=collections.defaultdict(set)
    for at,nexts in edges.items():
        for dst in nexts:predecessors[dst].add(at)
    for a,b in zip(ins,ins[1:]):assert predecessors[b.address]=={a.address}
    report=dict(status='PASS',module='msvcrt.dll',source=old['source'],source_sha256=old['source_sha256'],
                context_rva=old['rva'],patch_rva=old['exact_change']['rva'],original_context=old['original'],replacement_context=old['replacement'],
                owner=dict(root_rva=root,root_authority='Direct call from exported _control87',export_rva=exports['_control87'],caller_rva=0x4194,
                           instructions=len(seen),indirect_jumps=indirect,all_tail_blocks_traversed=True),
                raw_address_references=references,raw_coincidences=coincidences,
                no_known_interior_entries=True,dependent_predecessors={hex(at):sorted(predecessors[at]) for at in sorted(interior)},
                arbitrary_debugger_register_edits_not_promised=True,
                scope='All rooted control edges in the containing routine, every raw RVA/VA substring in the exact image, exports and HIGHLOW references. No arbitrary runtime hooks or debugger edits are assumed equivalent.')
    v.dump(OUT/'admission.json',report);print('ADMISSION PASS',len(seen),'instructions;',len(coincidences),'literal coincidences')


if __name__=='__main__':main()
