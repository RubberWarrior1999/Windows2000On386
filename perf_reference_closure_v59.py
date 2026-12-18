"""Typed byte references: calls alone never establish that code is unused."""
import bisect,collections
CLOSURE_CLASSES=('control','indirect','relocations','reads_copies','exceptions','selectors')
def certify_region(start,end,references,closure):
    assert start<end
    blockers=[r for r in references if start<r['end'] and r['start']<end and not r.get('retirement_certified',False)]
    missing=[k for k in CLOSURE_CLASSES if closure.get(k) is not True]
    return dict(free=not blockers and not missing,blocking_references=blockers,unclosed_classes=missing)

def scan_pe(pe,body,base,regions,site_roots,cs,budget=120000,*,seed_regions=True):
    """Recursive evidence plus explicit installed sites. Unknowns block closure.

    A reference is evidence, not proof of execution. Export/call roots provide
    inferred function membership, not symbol/PDB identity. Constant addresses
    are block-local and are invalidated across calls, branches and writes.
    """
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    starts=sorted(set(r['start'] for r in regions));atregion=collections.defaultdict(list)
    for r in regions:atregion[r['start']].append(r)
    prefix=[];highest=0
    for start in starts:highest=max(highest,max(r['end'] for r in atregion[start]));prefix.append(highest)
    def hits(lo,hi):
        # Helpers may overlap; retain all owners of intersecting bytes.
        pos=bisect.bisect_left(starts,hi)
        while pos and prefix[pos-1]>lo:
            pos-=1;start=starts[pos]
            for r in atregion[start]:
                if lo<r['end']:yield r
    def code(at):return any(s.Characteristics&0x20000000 and s.VirtualAddress<=at<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData) for s in pe.sections) and at<len(body)
    pe.parse_data_directories(directories=[0,5]);exports={x.address:(x.name.decode(errors='replace') if x.name else '#'+str(x.ordinal)) for x in getattr(getattr(pe,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if not x.forwarder}
    roots=set(exports)|{pe.OPTIONAL_HEADER.AddressOfEntryPoint};todo=[(r,None,'installed_site') for r in site_roots if code(r)]+[(r,None,'helper_entry') for r in starts if seed_regions and code(r)]+[(r,r,'entry_export') for r in roots if code(r)]
    seen={};refs=[];unknown=[];copies=[];calls=set();count=0
    def emit(source,target,width,kind,evidence,**extra):
        if target is None:return
        for region in hits(target,target+max(1,width)):
            refs.append(dict(region=region['id'],source_rva=source,start=max(target,region['start']),end=min(target+max(1,width),region['end']),type=kind,evidence=evidence,**extra))
    while todo and count<budget:
        at,owner,evidence=todo.pop();known={}
        while code(at) and at not in seen and count<budget:
            ins=next(md.disasm(body[at:at+15],at,count=1),None)
            if ins is None:break
            seen[at]=dict(size=ins.size,function_root=owner,function_name=exports.get(owner),evidence=evidence);count+=1;nxt=at+ins.size
            control=ins.group(cs.CS_GRP_JUMP) or ins.group(cs.CS_GRP_CALL)
            for op in ins.operands:
                if op.type==cs.x86.X86_OP_IMM:
                    value=op.imm&0xffffffff
                    if control:
                        emit(at,value,1,'control_direct',evidence)
                    elif base<=value<base+len(body):emit(at,value-base,1,'address_materialization',evidence,not_a_proved_read=True)
                elif op.type==cs.x86.X86_OP_MEM:
                    mem=op.mem;value=mem.disp;resolved=True
                    for reg,scale in [(mem.base,1),(mem.index,mem.scale)]:
                        if reg:
                            name=ins.reg_name(reg)
                            if name not in known:resolved=False;break
                            value+=known[name]*scale
                    if resolved:
                        value&=0xffffffff
                        if base<=value<base+len(body):emit(at,value-base,op.size,'address_materialization' if ins.mnemonic=='lea' else 'data_read_or_write',evidence,segment=ins.reg_name(mem.segment),access=int(op.access))
            if ins.mnemonic.split()[-1] in ['movsb','movsw','movsd','lodsb','lodsw','lodsd','cmpsb','cmpsw','cmpsd'] and not any(o.type==cs.x86.X86_OP_REG and ins.reg_name(o.reg).startswith('xmm') for o in ins.operands):
                # Unknown segment base, DF and runtime count remain obligations.
                width=1 if ins.mnemonic.endswith('b') else 2 if ins.mnemonic.endswith('w') else 4
                copies.append(dict(rva=at,assembly=ins.mnemonic+' '+ins.op_str,source=known.get('esi'),count=known.get('ecx'),segment_DF_runtime_unresolved=True))
                if 'esi' in known and base<=known['esi']<base+len(body):
                    n=known.get('ecx',1) if 'rep' in ins.mnemonic else 1
                    emit(at,known['esi']-base,max(1,n)*width,'copy_source_possible',evidence,requires_DF_segment_count=True)
            old=dict(known)
            try:
                for reg in ins.regs_access()[1]:
                    name=ins.reg_name(reg);aliases={'al':'eax','ah':'eax','ax':'eax','bl':'ebx','bh':'ebx','bx':'ebx','cl':'ecx','ch':'ecx','cx':'ecx','dl':'edx','dh':'edx','dx':'edx','si':'esi','di':'edi','bp':'ebp','sp':'esp'}
                    known.pop(aliases.get(name,name),None)
            except Exception:known.clear()
            ops=ins.operands
            if ins.mnemonic=='mov' and len(ops)==2 and ops[0].type==cs.x86.X86_OP_REG and ops[0].size==4:
                dst=ins.reg_name(ops[0].reg)
                if ops[1].type==cs.x86.X86_OP_IMM:known[dst]=ops[1].imm&0xffffffff
                elif ops[1].type==cs.x86.X86_OP_REG and ins.reg_name(ops[1].reg) in old:known[dst]=old[ins.reg_name(ops[1].reg)]
            if control:
                direct=bool(ops and ops[0].type==cs.x86.X86_OP_IMM)
                if direct:
                    target=ops[0].imm&0xffffffff
                    if code(target):todo.append((target,target if ins.group(cs.CS_GRP_CALL) else owner,'direct_call' if ins.group(cs.CS_GRP_CALL) else evidence))
                    if ins.group(cs.CS_GRP_CALL):calls.add(target)
                else:unknown.append(at)
                known.clear()
                if ins.mnemonic=='jmp':break
            if ins.group(cs.CS_GRP_RET) or ins.mnemonic in ['iret','iretd','ud2','int','hlt']:break
            at=nxt
    # Relocations are data/address references even outside decoded code.
    for block in getattr(pe,'DIRECTORY_ENTRY_BASERELOC',[]):
        for e in block.entries:
            if e.type==3 and e.rva+4<=len(body):
                value=int.from_bytes(body[e.rva:e.rva+4],'little')
                if base<=value<base+len(body):emit(e.rva,value-base,1,'relocation_pointer','PE relocation directory')
    return dict(references=refs,sites={str(r):seen.get(r) for r in site_roots},coverage=dict(decoded_instructions=count,budget=budget,budget_exhausted=count>=budget,unresolved_indirect_sites=unknown,all_indirect_entries_closed=False,all_reads_copies_closed=False),string_operations=copies,call_roots=len(calls))
