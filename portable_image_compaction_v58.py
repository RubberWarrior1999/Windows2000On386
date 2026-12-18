"""SHA-bound PE32 adapter for the generic compacting/closure engines.

Returns a proposal and unresolved obligations. Never changes an input image,
trusts a foreign certificate, or calls byte savings certified free space.
"""
import hashlib
from portable_compaction_v58 import compact,relocation_blocks,allocation_problem

def propose(raw,expected_sha256,start,end,edits,pefile,capstone,*,project,CPU,contract,graph=None,extra_references=(),entries=()):
    actual=hashlib.sha256(raw).hexdigest()
    if actual!=expected_sha256:raise ValueError('Exact image SHA256 mismatch')
    if not project or not CPU or not contract:raise ValueError('Independent project/CPU/contract required')
    pe=pefile.PE(data=raw)
    if pe.FILE_HEADER.Machine!=0x14c or pe.OPTIONAL_HEADER.Magic!=0x10b:raise ValueError('PE32 i386 only; other formats require an independent adapter')
    if not 0<=start<end<=pe.OPTIONAL_HEADER.SizeOfImage:raise ValueError('Function interval outside image')
    code=pe.get_data(start,end-start)
    if len(code)!=end-start:raise ValueError('Incomplete raw function bytes')
    base=pe.OPTIONAL_HEADER.ImageBase;relocs=[];references=[]
    for block in getattr(pe,'DIRECTORY_ENTRY_BASERELOC',[]):
        for e in block.entries:
            if e.type==0:continue
            if e.type!=3:raise ValueError('Unsupported relocation type')
            relocs.append(e.rva);field=pe.get_data(e.rva,4)
            if len(field)!=4:raise ValueError('Truncated relocation field')
            target=int.from_bytes(field,'little')-base
            if start<=e.rva<end or start<=target<end:references.append(dict(source=e.rva,target=target,width=4,kind='absolute',image_base=base,target_space='fixed_data' if target==end else 'code'))
    for ref in extra_references:
        if ref.get('image_sha256')!=actual:raise ValueError('Foreign reference evidence')
        before=bytes.fromhex(ref['expected_bytes'])
        if len(before)!=ref['width'] or pe.get_data(ref['source'],ref['width'])!=before:raise ValueError('Reference source bytes changed')
        references.append(ref)
    exports=[e for e in getattr(getattr(pe,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if not e.forwarder and start<=e.address<end]
    entry=pe.OPTIONAL_HEADER.AddressOfEntryPoint
    known=list(entries)+[e.address for e in exports]+([entry] if start<=entry<end else [])
    layout=compact(code,start,edits,capstone,entries=known,references=references,relocations=relocs)
    local={n['id']:n for n in (graph or {}).get('nodes',[]) if n.get('image_sha256')==actual}
    overlap={k:n for k,n in local.items() if n.get('start',n.get('RVA',-1))<end and n.get('end',n.get('RVA',-1)+1)>start}
    edges=[e for e in (graph or {}).get('edges',[]) if e['source'] in overlap or e['target'] in overlap]
    obligations=[dict(type=e.get('kind','typed reference'),source=e['source'],retired_by=[]) for e in edges]
    obligations += [dict(type=x,retired_by=[]) for x in ['Undiscovered indirect entries','Code observers and copied templates','Exception and return-address observers','Repeated whole-function measurements and stability']]
    if graph is not None and not local:obligations.append(dict(type='Supplied graph lacks this exact image; rebuild local dependencies',retired_by=[]))
    domain=project+':'+actual+':'+CPU+':'+contract
    problem=allocation_problem(layout,domain,image_sha256=actual,CPU=CPU,contract=contract,remaining_references=obligations)
    problem['project']=project
    return dict(status='BOUND_PE32_LAYOUT_NOT_ADMITTED',image_sha256=actual,project=project,CPU=CPU,contract=contract,layout=layout,
      relocation_directory=relocation_blocks([(r['new'],3) for r in layout['relocations']]),
      export_retargets=[dict(ordinal=e.ordinal,old=e.address,new=layout['mapping'][e.address],address_field_file_offset=e.address_offset) for e in exports if layout['mapping'][e.address]!=e.address],
      entry_retarget=dict(old=entry,new=layout['mapping'].get(entry,entry)),
      graph_binding=dict(same_image_nodes=len(local),overlapping_nodes=len(overlap),typed_incident_edges=edges,foreign_certificates_imported=False),
      allocation_problem=problem,potential_bytes=layout['potential_bytes'],certified_bytes=0,reused_bytes=0,image_bytes_written=0,
      required_adapter_checks=['Export table/checksum writes and relocation-directory placement/capacity','SEH/scope tables, debug data, relocatable CALL returns and all code observers','All indirect entries and constraints hold on every reachable path'])
