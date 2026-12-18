"""Portable, read-only-by-default PE32 relocation inventory/planner.

No dependency on a project manifest. Callers own provenance and publication.
Only ABSOLUTE and HIGHLOW are admitted; other types fail closed, including
HIGHADJ's paired words. No claim of arbitrary application .reloc introspection.
"""
import struct, collections

class RelocError(ValueError): pass

def require(ok, message):
    if not ok: raise RelocError(message)

def raw_offset(pe, rva, size=1):
    require(size>=0 and 0<=rva<=0xffffffff-size+1, 'RVA arithmetic overflow')
    if rva+size<=pe.OPTIONAL_HEADER.SizeOfHeaders:
        return rva
    ss=[s for s in pe.sections if s.VirtualAddress<=rva and rva+size<=s.VirtualAddress+s.SizeOfRawData]
    require(len(ss)==1, 'Not exactly one raw-backed section')
    return ss[0].PointerToRawData+rva-ss[0].VirtualAddress

def inventory(pe, raw):
    require(pe.OPTIONAL_HEADER.Magic==0x10b and pe.FILE_HEADER.Machine==0x14c,'Only PE32 i386')
    d=pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
    if d.Size==0 and d.VirtualAddress==0:
        return dict(directory_rva=0,directory_offset=0,directory_size=0,blocks=[],HIGHLOW=[],ABSOLUTE=0)
    require(d.Size>0 and d.VirtualAddress%4==0,'Missing/unaligned relocation directory')
    start=raw_offset(pe,d.VirtualAddress,d.Size);end=start+d.Size
    require(end<=len(raw),'Directory outside file')
    for i,other in enumerate(pe.OPTIONAL_HEADER.DATA_DIRECTORY):
        if i in [4,5] or not other.Size:continue
        require(not (other.VirtualAddress<d.VirtualAddress+d.Size and d.VirtualAddress<other.VirtualAddress+other.Size),'Overlapping PE data directory')
    blocks=[];cursor=start;all_sites=[]
    while cursor<end:
        require(cursor%4==0 and cursor+8<=end,'Truncated/unaligned block')
        page,size=struct.unpack_from('<II',raw,cursor)
        require(page%4096==0 and page<pe.OPTIONAL_HEADER.SizeOfImage,'Invalid block page')
        require(size>=8 and size%4==0 and cursor+size<=end,'Invalid block size')
        entries=[]
        for off in range(cursor+8,cursor+size,2):
            word=struct.unpack_from('<H',raw,off)[0];kind=word>>12;at=page+(word&4095)
            require(kind in [0,3],'Unsupported relocation type / paired entry')
            if kind:
                require(at+4<=pe.OPTIONAL_HEADER.SizeOfImage,'Field outside image')
                raw_offset(pe,at,4)
                require(not(at<d.VirtualAddress+d.Size and d.VirtualAddress<at+4),'Relocation modifies relocation directory')
                all_sites.append(at)
            entries.append(dict(file_offset=off,word=word,type=kind,rva=at))
        blocks.append(dict(page=page,file_offset=cursor,size=size,entries=entries,ABSOLUTE=sum(e['type']==0 for e in entries)))
        cursor+=size
    require(cursor==end,'Directory tail not consumed')
    check_fields(all_sites)
    return dict(directory_rva=d.VirtualAddress,directory_offset=start,directory_size=d.Size,blocks=blocks,HIGHLOW=all_sites,ABSOLUTE=sum(b['ABSOLUTE'] for b in blocks))

def check_fields(fields):
    ordered=sorted(fields)
    require(len(set(ordered))==len(ordered),'Duplicate HIGHLOW')
    require(all(b>=a+4 for a,b in zip(ordered,ordered[1:])),'Overlapping HIGHLOW fields')
    # Unaligned 32-bit immediates are legal. Report alignment, never round them.

def plan(inv, remove, add, native_evidence):
    old=set(inv['HIGHLOW']);remove=set(remove);add=set(add)
    require(remove<=old,'Removing unknown relocation')
    require(add<=set(native_evidence),'Missing native HIGHLOW evidence')
    desired=(old-remove)|add;check_fields(desired)
    slots=collections.defaultdict(list)
    for b in inv['blocks']:
        for e in b['entries']:
            if e['type']==0 or e['rva'] in remove:slots[b['page']].append(e['file_offset'])
    needs=collections.defaultdict(list)
    for at in sorted(add-old):needs[at&~4095].append(at)
    assignments=[];shortages=[]
    for page,fields in sorted(needs.items()):
        pool=slots[page]
        for at,off in zip(fields,pool):assignments.append(dict(rva=at,slot_file_offset=off,page=page))
        if len(fields)>len(pool):shortages.append(dict(page=page,needed=len(fields),available=len(pool),unassigned=fields[len(pool):]))
    # Exact bipartite matching: edges exist iff slot and relocation share page.
    # Disjoint complete page components: min(demand,capacity) is maximum.
    page_fields=collections.defaultdict(list)
    for at in sorted(desired):page_fields[at&~4095].append(at)
    encoded=[];models=[]
    for page,fields in sorted(page_fields.items()):
        words=[0x3000|(at&4095) for at in fields]
        if len(words)%2:words.append(0)
        size=8+2*len(words);encoded.append(bytearray(struct.pack('<II',page,size)+struct.pack('<'+'H'*len(words),*words)))
        models.append(dict(page=page,required_HIGHLOW=len(fields),minimum_block_size=size,padding_words=len(words)-len(fields)))
    minimum=sum(map(len,encoded));budget=inv['directory_size'];remaining=budget-minimum
    feasible=bool(encoded) and remaining>=0 and remaining%4==0
    rebuilt=None
    if feasible:
        last=encoded[-1];struct.pack_into('<I',last,4,len(last)+remaining);last.extend(bytes(remaining));rebuilt=b''.join(encoded)
    return dict(assignments=assignments,shortages=shortages,same_page_feasible=not shortages,desired_HIGHLOW=sorted(desired),remove=sorted(remove),add=sorted(add-old),page_model=models,minimum_directory_bytes=minimum,available_directory_bytes=budget,spare_bytes=remaining,repack_feasible=feasible,rebuilt=rebuilt,alignment_histogram=dict(collections.Counter(at%4 for at in desired)))

def apply(pe,raw,inv,proposal,patches,repack=False):
    require(proposal['repack_feasible'] if repack else proposal['same_page_feasible'],'Infeasible assignment')
    result=bytearray(raw);allowed=set()
    if repack:
        off=inv['directory_offset'];result[off:off+inv['directory_size']]=proposal['rebuilt'];allowed.update(range(off,off+inv['directory_size']))
    else:
        for b in inv['blocks']:
            for e in b['entries']:
                if e['type']==3 and e['rva'] in proposal['remove']:
                    off=e['file_offset'];result[off:off+2]=b'\0\0';allowed.update([off,off+1])
        for a in proposal['assignments']:
            off=a['slot_file_offset'];struct.pack_into('<H',result,off,0x3000|(a['rva']&4095));allowed.update([off,off+1])
    writes={}
    for patch in patches:
        off=raw_offset(pe,patch['rva'],len(patch['new']))
        require(raw[off:off+len(patch['old'])]==patch['old'],'Wrong restoration source bytes')
        require(len(patch['old'])==len(patch['new']),'Restoration must keep size')
        for i,b in enumerate(patch['new']):
            require(off+i not in writes or writes[off+i]==b,'Conflicting restoration windows');writes[off+i]=b
    for off,b in writes.items():result[off]=b;allowed.add(off)
    return result,allowed
