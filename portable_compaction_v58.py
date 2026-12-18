"""Conservative USE16/USE32 layout engine. No discovery claim or patch authority.

Coordinates and reference closure come from a local, image-bound adapter.
Unknown interior entries, overflowing branches and edited relocation fields fail
closed. It emits an auditable layout, not an integration certificate.
"""
import hashlib,struct

GATES=('functional','entries','exceptions','atomicity','ABI','layout','reads_copies','measurement')

def compact(code,start,edits,cs,*,bits=32,entries=(),references=(),relocations=()):
    if bits not in (16,32):raise ValueError('Only USE16/USE32')
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32 if bits==32 else cs.CS_MODE_16);md.detail=True
    ins=list(md.disasm(code,start));end=start+len(code)
    if sum(i.size for i in ins)!=len(code):raise ValueError('Incomplete instruction coverage')
    boundaries={i.address for i in ins}|{end};edits=sorted(edits,key=lambda e:e['start']);previous=start
    for e in edits:
        if not previous<=e['start']<e['end']<=end or e['start'] not in boundaries or e['end'] not in boundaries:raise ValueError('Overlapping or unaligned edit')
        body=bytes.fromhex(e['bytes']);dec=list(md.disasm(body,0))
        if not body or sum(i.size for i in dec)!=len(body):raise ValueError('Replacement not completely decoded')
        if len(body)>e['end']-e['start']:raise ValueError('This engine compacts; expansion requires a different layout')
        if any(i.group(cs.CS_GRP_JUMP) or i.group(cs.CS_GRP_CALL) for i in dec):raise ValueError('Replacement control flow needs an explicit assembler adapter')
        previous=e['end']
    chunks=[];mapping={};at=start;skip=start
    for i in ins:
        if i.address<skip:continue
        edit=next((e for e in edits if e['start']==i.address),None)
        blob=bytes.fromhex(edit['bytes']) if edit else bytes(i.bytes)
        mapping[i.address]=at
        if edit:
            replacement_boundaries={j.address for j in md.disasm(blob,0)}
            for old,offset in edit.get('entry_map',{}).items():
                old=int(old)
                if old not in boundaries or not edit['start']<=old<edit['end'] or offset not in replacement_boundaries:raise ValueError('Invalid interior-entry map')
                mapping[old]=at+offset
            skip=edit['end']
        chunks.append(dict(old=i.address,new=at,old_size=(edit['end']-i.address) if edit else i.size,bytes=bytearray(blob),instruction=i,edited=bool(edit)))
        at+=len(blob)
    mapping[end]=at
    def target(old):
        if start<=old<end:
            if old not in mapping:raise ValueError('Unmapped interior target: '+hex(old))
            return mapping[old]
        return old
    def location(old,width):
        if not start<=old<end:return old
        for c in chunks:
            if c['old']<=old and old+width<=c['old']+c['old_size']:
                if c['edited']:raise ValueError('Reference/relocation source inside replaced bytes')
                return c['new']+old-c['old']
        raise ValueError('Reference crosses an instruction boundary')
    for entry in entries:target(entry)
    control=[]
    for c in chunks:
        i=c['instruction'];blob=c['bytes']
        if not c['edited'] and (i.group(cs.CS_GRP_JUMP) or i.group(cs.CS_GRP_CALL)) and i.operands and i.operands[0].type==cs.x86_const.X86_OP_IMM:
            if bits==16:raise ValueError('USE16 relative wrap requires segment-local adapter')
            dest=target(i.operands[0].imm);delta=dest-c['new']-len(blob)
            try:blob[i.imm_offset:i.imm_offset+i.imm_size]=delta.to_bytes(i.imm_size,'little',signed=True)
            except OverflowError:raise ValueError('Branch displacement overflow; widening not authorized')
            control.append(dict(source_old=c['old'],source_new=c['new'],target_old=i.operands[0].imm,target_new=dest))
    result=bytearray().join(c['bytes'] for c in chunks);patches=[]
    occupied=set()
    for ref in references:
        width=ref['width'];source=location(ref['source'],width);dest=ref['target'] if ref.get('target_space')=='fixed_data' else target(ref['target']);kind=ref['kind']
        if width not in (2,4):raise ValueError('Unsupported pointer width')
        if kind=='absolute':value=ref.get('image_base',0)+dest;signed=False
        elif kind=='relative':value=dest-mapping.get(ref['origin'],ref['origin']);signed=True
        else:raise ValueError('Unsupported reference kind')
        try:blob=value.to_bytes(width,'little',signed=signed)
        except OverflowError:raise ValueError('Reference overflow')
        field=set(range(source,source+width))
        if occupied&field:raise ValueError('Overlapping reference writes')
        occupied|=field
        if start<=source<at:result[source-start:source-start+width]=blob
        patches.append(dict(source_old=ref['source'],source_new=source,target_old=ref['target'],target_new=dest,bytes=blob.hex(),kind=kind))
    moved=[dict(old=r,new=location(r,4)) for r in relocations]
    if len({r['new'] for r in moved})!=len(moved):raise ValueError('Relocations alias after compaction')
    return dict(code=bytes(result),mapping=mapping,direct_transfers=control,references=patches,relocations=moved,
        potential_tail=[at,end],potential_bytes=end-at,certified_bytes=0,reused_bytes=0,entry_map_is_semantic_proof=False,
        source_sha256=hashlib.sha256(code).hexdigest(),integration_approved=False)

def relocation_blocks(entries):
    """Rebuild PE HIGHLOW/ABSOLUTE blocks, including moves across 4 KiB pages."""
    pages={};seen=set()
    for rva,kind in entries:
        if kind==0:continue
        if kind!=3:raise ValueError('Only PE32 HIGHLOW supported')
        if rva in seen:raise ValueError('Duplicate relocation')
        seen.add(rva);pages.setdefault(rva&~4095,[]).append(0x3000|(rva&4095))
    out=bytearray()
    for page,words in sorted(pages.items()):
        words.sort()
        if len(words)%2:words.append(0)
        out+=struct.pack('<II',page,8+len(words)*2)+struct.pack('<'+'H'*len(words),*words)
    return bytes(out)

def allocation_problem(result,domain,*,image_sha256,CPU,contract,remaining_references=()):
    """Connect potential intervals to the staged integer selector, always gated.

    This engine cannot issue certificates. Separate local validators must bind
    evidence and all gates before another component can allocate the tail.
    """
    lo,hi=result['potential_tail'];identifier='compact:'+image_sha256+':'+hex(lo)
    node=dict(id=identifier,domain=domain,kind='producer',certificate=None,gates=dict.fromkeys(GATES,False),
              produce_bytes=hi-lo,remaining_references=list(remaining_references),rewrite_window=[min(result['mapping']),max(result['mapping'])])
    node['gates']['layout']=True
    return dict(domain=domain,image_sha256=image_sha256,CPU=CPU,contract=contract,nodes=[node],
                regions=[dict(id=identifier+':tail',domain=domain,start=lo,end=hi,provided_by=identifier,certified_existing=False)] if hi>lo else [])
