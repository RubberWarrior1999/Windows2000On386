"""Small, verified instruction windows for native 386 byte swaps.

Original RVAs are retained. All runtime selection is at module entry. A work
copy of the register frame delays publication until every memory operation is
admitted. Rejected operands restore the exact original window before executing
it at its original PC; no partially completed block is retried.
"""
import struct,collections,bisect
import direct_386_backend as d
from capstone import CS_GRP_JUMP,CS_GRP_CALL,CS_GRP_RET
from capstone.x86_const import X86_OP_REG,X86_OP_IMM,X86_OP_MEM

FAMILIES={}
for full,aliases in {'eax':('eax','ax','al','ah'),'ebx':('ebx','bx','bl','bh'),
 'ecx':('ecx','cx','cl','ch'),'edx':('edx','dx','dl','dh'),
 'esi':('esi','si'),'edi':('edi','di'),'ebp':('ebp','bp'),'esp':('esp','sp')}.items():
    for name in aliases:FAMILIES[name]=(full,8 if name in ('ah','bh','ch','dh') else 0)
ALU={'add','sub','adc','sbb','and','or','xor','cmp','test','inc','dec','neg','not',
     'shl','sal','shr','sar','rol','ror','rcl','rcr','shld','shrd'}
W={name:offset-36 for name,offset in d.SAVED.items()};WF=-4
TMPFLAGS=-40

def operand(i,o):
    if o.type==X86_OP_REG:
        name=i.reg_name(o.reg)
        if name not in FAMILIES:raise ValueError('Non-GPR register '+name)
        family,shift=FAMILIES[name]
        return dict(kind='reg',name=name,family=family,shift=shift,width=o.size)
    if o.type==X86_OP_IMM:return dict(kind='imm',value=o.imm&0xffffffff,width=o.size)
    if o.type==X86_OP_MEM:
        m=o.mem;segment=i.reg_name(m.segment) if m.segment else ''
        if segment not in ('','ds','ss'):raise ValueError('Special segment needs a separate address proof')
        base=i.reg_name(m.base) if m.base else '';index=i.reg_name(m.index) if m.index else ''
        if any(n and n not in d.SAVED for n in (base,index)):raise ValueError('Non-32-bit address')
        return dict(kind='mem',base=base,index=index,scale=m.scale,disp=m.disp&0xffffffff,width=o.size,segment=segment)
    raise ValueError('Unsupported operand')

def instruction(i,p):
    if not i.id:raise ValueError('Data / unrecognized instruction')
    op=i.mnemonic.removeprefix('lock ');args=[operand(i,o) for o in i.operands]
    if any(x in i.prefix for x in (0x67,0xf2,0xf3)):raise ValueError('Address/repeat prefix')
    if op not in ALU|{'bswap','xadd','cmpxchg','mov','movzx','movsx','lea','nop','pop','ret','call','jmp'} and not op.startswith('j'):
        raise ValueError('Instruction requires a different block contract: '+op)
    if op in ALU and (not args or (args[0]['kind']!='reg' and not(op in ('cmp','test') and args[0]['kind']=='mem'))):
        raise ValueError('Memory ALU side effect')
    if op in ('mov','movzx','movsx'):
        if len(args)!=2 or (args[0]['kind']=='mem' and (op!='mov' or args[1]['kind']=='mem')):raise ValueError('Unsupported MOV')
    if op=='pop' and (len(args)!=1 or args[0]['kind']!='reg' or args[0]['width']!=4):raise ValueError('Unsupported POP')
    if op=='bswap' and (len(args)!=1 or args[0]['kind']!='reg' or args[0]['width']!=4):raise ValueError('Unsupported BSWAP')
    if op in ('xadd','cmpxchg') and not(len(args)==2 and args[0]['kind']=='mem' and args[1]['kind']=='reg' and args[0]['width']==args[1]['width']==4):
        raise ValueError('Unsupported atomic form')
    if args and args[0].get('family')=='esp' and op not in ('pop','bswap','cmp','test'):
        raise ValueError('Stack allocation / reassignment inside window')
    if any(a.get('width',4)>4 for a in args):raise ValueError('Non-scalar operand')
    if op in ('call','jmp') or op.startswith('j'):
        if len(args)!=1:raise ValueError('Unsupported control transfer')
        if op not in ('call','jmp') and args[0]['kind']!='imm':raise ValueError('Indirect conditional branch')
    cache=getattr(p,'_block_relocation_entries',None)
    if cache is None:
        entries=sorted((e.rva,e.type) for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for e in block.entries if e.type)
        cache=([at for at,typ in entries],entries);p._block_relocation_entries=cache
    addresses,entries=cache;rel=[]
    lo=bisect.bisect_right(addresses,i.address-4);hi=bisect.bisect_left(addresses,i.address+i.size)
    for at,typ in entries[lo:hi]:
        if typ!=3 or not(i.address<=at and at+4<=i.address+i.size):raise ValueError('Partial/unsupported relocation')
        rel.append(at)
    return dict(rva=i.address,size=i.size,bytes=i.bytes.hex(),op=op,args=args,relocations=rel,locked=i.mnemonic.startswith('lock '),
                imm_offset=i.imm_offset,disp_offset=i.disp_offset)

def index_image(p):
    cache=getattr(p,'_block_index',None)
    if cache:return cache
    # Store lightweight decode tuples, not hundreds of thousands of detail objects.
    md=d.Cs(d.CS_ARCH_X86,d.CS_MODE_32);md.skipdata=True
    forward={};previous={};direct=collections.defaultdict(set)
    for sec in p.sections:
        if not sec.Characteristics&0x20000000:continue
        for at,n,op,args in md.disasm_lite(sec.get_data(),sec.VirtualAddress):
            if op=='.byte':continue
            forward[at]=(n,op,args);previous[at+n]=at
            if op.startswith(('j','call','loop')) and args.startswith('0x'):
                try:direct[int(args,16)].add(at)
                except ValueError:pass
    targets,rel=d.code_boundaries(p)
    fixed={p.OPTIONAL_HEADER.AddressOfEntryPoint}
    fixed.update(e.address for e in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if not e.forwarder)
    for at in rel:
        value=int.from_bytes(p.get_data(at,4),'little')-p.OPTIONAL_HEADER.ImageBase
        if 0<=value<p.OPTIONAL_HEADER.SizeOfImage:fixed.add(value)
    cache=(forward,previous,direct,fixed,rel);p._block_index=cache
    return cache

def valid_window(p,start,end,forbidden):
    forward,previous,direct,fixed,rel=index_image(p)
    if end-start<5 or (start&~4095)!=((end-1)&~4095):raise ValueError('Short/cross-page window')
    patch_end=start
    while patch_end-start<5:
        i=next(d.MD.disasm(p.get_data(patch_end,15),patch_end),None)
        if i is None:raise ValueError('No detour prefix')
        patch_end+=i.size
    if patch_end>end:raise ValueError('Detour prefix exceeds trace')
    if any(start<b and patch_end>a for a,b in forbidden):raise ValueError('Overlaps an existing detour')
    for target in fixed:
        if start<target<patch_end:raise ValueError('Export/relocated interior entry')
    for target,origins in direct.items():
        if start<target<patch_end and any(not(start<=a<end) for a in origins):raise ValueError('External branch enters the window')
    ir=[];at=start;terminal=False
    while at<end:
        if terminal:
            if p.get_data(at,1) not in (b'\xcc',b'\x90'):raise ValueError('Non-padding after terminal transfer')
            at+=1;continue
        i=next(d.MD.disasm(p.get_data(at,15),at),None)
        if i is None or at+i.size>end:raise ValueError('Instruction boundary mismatch')
        x=instruction(i,p);ir.append(x);at+=i.size
        if x['op'] in ('ret','call','jmp'):terminal=True
    if any(x['op']=='call' and x['rva']+x['size']!=end for x in ir):raise ValueError('CALL return address would be inside overwritten bytes')
    for x in ir:
        if x['op'].startswith('j') and x['args'][0]['kind']=='imm':
            target=x['args'][0]['value']
            if start<=target<end and target not in {i['rva'] for i in ir}:raise ValueError('Branch into an instruction/padding')
    return ir

def plan_bswaps(p,sites,forbidden=()):
    forward,previous,direct,fixed,rel=index_image(p);plans=[];pending=[];covered=set();occupied=list(forbidden)
    by_rva={x['rva']:x for x in sites}
    for site in sorted(sites,key=lambda x:x['rva']):
        at=site['rva']
        if at in covered:continue
        # Include adjacent swaps so a 64-bit pair shares one detour/frame.
        cluster_end=at+site['size']
        while cluster_end in by_rva and cluster_end not in fixed and not any(a<at or a>=cluster_end+2 for a in direct.get(cluster_end,())):
            cluster_end+=by_rva[cluster_end]['size']
        starts=[at];s=at
        for _ in range(6):
            s=previous.get(s)
            if s is None or at-s>24:break
            starts.append(s)
        ends=[cluster_end];e=cluster_end
        for _ in range(6):
            i=next(d.MD.disasm(p.get_data(e,15),e),None)
            if i is None or e+i.size-at>32:break
            e+=i.size;ends.append(e)
            if i.mnemonic in ('ret','jmp'):
                for extra in range(1,5):ends.append(e+extra)
                break
            if i.mnemonic=='call':break
        candidates=[];reasons=collections.Counter()
        for start in starts:
            for end in ends:
                try:
                    ir=valid_window(p,start,end,occupied)
                    patch_end=start
                    for x in ir:
                        patch_end=x['rva']+x['size']
                        if patch_end-start>=5:break
                    found=[]
                    for ins in ir:
                        if ins['op'] not in ('bswap','xadd','cmpxchg'):continue
                        target=ins['rva']
                        dominated=not any(start<t<=target for t in fixed) and not any(start<t<=target and any(not(start<=a<end) for a in origins) for t,origins in direct.items())
                        if target<patch_end or dominated:found.append(target)
                    if at not in found:raise ValueError('No target swap')
                    # Prefer short/register-only windows and no control transfer.
                    score=(sum(x['op'] in ('call','ret') or x['op'].startswith('j') for x in ir)*10+
                           sum(a['kind']=='mem' for x in ir for a in x['args'])*4+len(ir),end-start,-len(found))
                    candidates.append((score,start,end,ir,found,patch_end-start))
                except ValueError as ex:reasons[str(ex)]+=1
        if not candidates:
            special=mmx_suffix_plan(p,site,occupied)
            if special:
                plans.append(special);covered.add(at);occupied.append((special['rva'],special['rva']+special['window_size']));continue
            pending.append(dict(site,reason='No proved local window',details=dict(reasons)));continue
        _,start,end,ir,found,patch_size=min(candidates,key=lambda x:x[0]);occupied.append((start,start+patch_size));covered.update(found)
        reloc=[r for r in rel if start<=r and r+4<=end]
        plans.append(dict(rva=start,window_size=end-start,patch_size=patch_size,window_bytes=p.get_data(start,end-start).hex(),
                          original_base=p.OPTIONAL_HEADER.ImageBase,relocations=reloc,ir=ir,
                          optimized_instruction_rvas=found,op='bswap_block'))
    # A later combined window may have covered a previously pending site.
    return plans,[x for x in pending if x['rva'] not in covered]

def mmx_suffix_plan(p,site,forbidden):
    """Relocate only an original register-only MMX instruction, never emulate it.

    The emitted alias maps an MMX #UD to its exact original PC with all GPRs,
    flags and SP already restored. Unsupported MMX remains unsupported; BSWAP
    no longer causes the exception. This is a copied hardware-dependent path.
    """
    at=site['rva'];ins=list(d.MD.disasm(p.get_data(at,20),at))
    if len(ins)<2 or ins[0].mnemonic!='bswap':return None
    tail=ins[1]
    if tail.mnemonic not in ('movd','movq') or any(o.type!=X86_OP_REG for o in tail.operands):return None
    if not any(tail.reg_name(o.reg).startswith('mm') for o in tail.operands):return None
    end=tail.address+tail.size
    if end-at<5 or (at&~4095)!=((end-1)&~4095):return None
    _,_,direct,fixed,rel=index_image(p)
    if any(at<t<end for t in fixed) or any(at<t<end and any(not(at<=src<end) for src in origins) for t,origins in direct.items()):return None
    if any(at<right and end>left for left,right in forbidden):return None
    if any(at<r+4 and end>r for r in rel):return None
    return dict(rva=at,window_size=end-at,window_bytes=p.get_data(at,end-at).hex(),original_base=p.OPTIONAL_HEADER.ImageBase,
                relocations=[],op='bswap_mmx_copy',dest_register=site['dest_register'],
                suffix_bytes=tail.bytes.hex(),original_fault_rva=tail.address,
                optimized_instruction_rvas=[at],hardware_requirement_preserved='Original register-only MMX operation; no MMX emulation')

def compile_mmx_suffix(plan,rva):
    x=dict(rva=plan['rva'],window_size=plan['window_size'],suffix_bytes=plan['suffix_bytes'],op='bswap',dest_register=plan['dest_register'])
    binary=d.thunk(x,rva)
    offset=len(binary)-5-len(bytes.fromhex(plan['suffix_bytes']))
    assert binary[offset:offset+len(bytes.fromhex(plan['suffix_bytes']))]==bytes.fromhex(plan['suffix_bytes'])
    alias=dict(rva=rva+offset,size=len(bytes.fromhex(plan['suffix_bytes'])),bytes=plan['suffix_bytes'],op='native_ud_alias',
               original_fault_rva=plan['original_fault_rva'],restore_rva=plan['rva'],restore_bytes=plan['window_bytes'],
               reason='Preserve original MMX #UD address, GPRs, flags and stack after a direct BSWAP')
    return binary,alias

def literal_parts(raw,at,relocations):
    rel=set(relocations);offset=0
    while offset<len(raw):
        rva=at+offset
        if rva in rel:
            yield rva,raw[offset:offset+4],True;offset+=4;continue
        boundary=min([len(raw)]+[r-at for r in rel if r>rva])
        n=4 if boundary-offset>=4 else 2 if boundary-offset>=2 else 1
        yield rva,raw[offset:offset+n],False;offset+=n

def check_bytes(plan,label):
    a=[]
    for at,raw,rel in literal_parts(bytes.fromhex(plan['window_bytes']),plan['rva'],plan.get('relocations',[])):
        if rel:a += [f'lea eax,[ebx+{(int.from_bytes(raw,"little")-plan["original_base"])&0xffffffff}]',f'cmp dword ptr [ebx+{at}],eax']
        else:a += [f'cmp { {1:"byte",2:"word",4:"dword"}[len(raw)] } ptr [ebx+{at}],{int.from_bytes(raw,"little")}']
        a += [f'jne {label}']
    return a

def restore(plan):
    a=[]
    size=plan.get('patch_size',plan['window_size'])
    for at,raw,rel in literal_parts(bytes.fromhex(plan['window_bytes'])[:size],plan['rva'],[r for r in plan.get('relocations',[]) if r<plan['rva']+size]):
        if rel:a += [f'lea eax,[ebx+{(int.from_bytes(raw,"little")-plan["original_base"])&0xffffffff}]',f'mov [ebx+{at}],eax']
        else:a += [f'mov { {1:"byte",2:"word",4:"dword"}[len(raw)] } ptr [ebx+{at}],{int.from_bytes(raw,"little")}']
    return a

def compile_block(plan,rva):
    ir=plan['ir'];writes=[];a=[];exits=[]
    for x in ir:
        if x['op'] in ('mov','xadd','cmpxchg') and x['args'][0]['kind']=='mem':writes.append((x['rva'],x['args'][0]['width']))
    slots={at:-64-12*n for n,(at,width) in enumerate(writes)}
    local=d.align(80+len(writes)*12,16)
    a += ['push 0','push 0','pushfd','cli','pushad','mov ebp,esp',f'sub esp,{local}',
          'call anchor','anchor: pop ebx','sub ebx,0x12345678',
          'test dword ptr [ebp+32],0x100','jnz cold','cld',
          'mov esi,ebp','lea edi,[ebp-36]','mov ecx,9','rep movs dword ptr es:[edi],dword ptr [esi]',
          # PUSH 0, PUSH 0, PUSHFD precede PUSHAD's saved ESP.
          'add dword ptr [ebp-24],12']
    for slot in slots.values():a += [f'mov dword ptr [ebp+{slot}],0']

    def read_reg(o,temp='eax'):
        code=[f'mov {temp},[ebp+{W[o["family"]]}]']
        if o['shift']:code += [f'shr {temp},{o["shift"]}']
        return code
    def constant(value,temp,reloc=False):
        return [f'lea {temp},[ebx+{(value-plan["original_base"])&0xffffffff}]'] if reloc else [f'mov {temp},{value&0xffffffff}']
    def address(o,x,temp='edi'):
        relocated=x['rva']+x['disp_offset'] in x['relocations']
        code=constant(o['disp'],temp,relocated)
        for reg,scale in ((o['base'],1),(o['index'],o['scale'])):
            if reg:
                code += [f'mov eax,[ebp+{W[reg]}]']
                if scale!=1:code += [f'shl eax,{ {2:1,4:2,8:3}[scale] }']
                code += [f'add {temp},eax']
        return code
    serial=[0]
    def guard(width,write=False):
        serial[0]+=1;s=serial[0]
        code=['cmp edi,0x10000','jb cold','cmp edi,0x7fff0000',f'jb range{s}',
              'cmp edi,0x80000000','jb cold',f'range{s}:',
              # Reject addresses overlapping this helper's private stack frame.
              f'lea eax,[ebp-{local}]',f'lea edx,[edi+{width}]','cmp edx,eax',f'jbe scratch{s}',
              'lea eax,[ebp+44]','cmp edi,eax','jb cold',f'scratch{s}:',
              'mov edx,edi','and edx,0xfff',f'cmp edx,{4096-width}','ja cold',
              'mov edx,edi','shr edx,22','mov eax,[edx*4+0xc0300000]',
              'test eax,1','jz cold','test eax,0x98','jnz cold']
        if write:code+=['test eax,2','jz cold']
        code+=['cmp edi,0x80000000',f'jae pde{s}','test eax,4','jz cold',f'pde{s}:',
               'mov edx,edi','shr edx,10','and edx,0x3ffffc','mov eax,[edx+0xc0000000]',
               'test eax,1','jz cold','test eax,0x18','jnz cold']
        if write:code+=['mov edx,eax','and edx,0x603','cmp edx,3','jne cold']
        code+=['cmp edi,0x80000000',f'jae pte{s}','test eax,4','jz cold',f'pte{s}:',
               'and eax,0xfffff000','cmp eax,0x2000000','jae cold','cmp eax,0xa0000',
               f'jb ram{s}','cmp eax,0x100000','jb cold',f'ram{s}:']
        return code
    def read(o,x,temp='eax'):
        if o['kind']=='reg':return read_reg(o,temp)
        if o['kind']=='imm':return constant(o['value'],temp,x['rva']+x['imm_offset'] in x['relocations'])
        code=address(o,x)+guard(o['width'])
        # A deferred earlier write must not change this read's value. Alias
        # cases execute the original block via the cold route instead.
        for at,width in writes:
            if at>=x['rva']:break
            slot=slots[at];serial[0]+=1;s=serial[0]
            code += [f'cmp dword ptr [ebp+{slot}],0',f'je noalias{s}',
                     f'mov eax,[ebp+{slot+4}]',f'lea edx,[edi+{o["width"]}]','cmp edx,eax',f'jbe noalias{s}',
                     f'add eax,{width}','cmp edi,eax','jb cold',f'noalias{s}:']
        kind={1:'byte',2:'word',4:'dword'}[o['width']]
        code += [f'mov {temp},dword ptr [edi]'] if o['width']==4 else [f'movzx {temp},{kind} ptr [edi]']
        return code
    def write_reg(o):
        mask=((1<<(8*o['width']))-1)&0xffffffff
        if o['width']==4:return [f'mov [ebp+{W[o["family"]]}],eax']
        return [f'and eax,{mask}',f'shl eax,{o["shift"]}',f'mov edx,[ebp+{W[o["family"]]}]',
                f'and edx,{(~(mask<<o["shift"]))&0xffffffff}','or eax,edx',f'mov [ebp+{W[o["family"]]}],eax']
    def flags_load():return [f'push dword ptr [ebp+{WF}]','and dword ptr [esp],0xfffffcff','popfd']
    def flags_capture():return ['pushfd',f'pop dword ptr [ebp+{TMPFLAGS}]']
    def flags_merge():return [f'mov eax,[ebp+{TMPFLAGS}]',f'and eax,{d.FLAGS}',f'and dword ptr [ebp+{WF}],{(~d.FLAGS)&0xffffffff}',f'or [ebp+{WF}],eax']
    def exit_label(kind,target=None,imm=0):
        label=f'exit{len(exits)}';exits.append((label,kind,target,imm));return label
    def expression(e):
        op=e[0]
        if op=='reg':return [f'mov eax,[ebp+{W[e[1]]}]']
        if op=='const':return constant(e[1],'eax',e[2])
        code=expression(e[1])
        if op in ('not','neg'):return code+[f'{op} eax']
        if op in ('shl','shr','sar','rol','ror'):return code+[f'{op} eax,{e[2]}']
        code+=['push eax']+expression(e[2])+['pop edx']
        if op=='sub':code+=['sub edx,eax','mov eax,edx']
        else:code += [f'{op} eax,edx']
        return code
    starts={x['rva'] for x in ir}
    for x in ir:
        at=x['rva'];op=x['op'];args=x['args'];a += [f'i{at}:']
        if op=='nop':continue
        if op=='native_add_dead':
            a += address(args[0],x)+guard(4,True)
            # A self-map/PTE destination could invalidate a preflighted load.
            a += ['cmp edi,0xc0000000',f'jb atomic_object{at}','cmp edi,0xc0400000','jb cold',f'atomic_object{at}:',
                  'mov [ebp-52],edi']
            proof=x['proof']
            if proof['kind']=='guarded_straight_line_memory_kill':
                a += expression(proof['address_expression'])+['mov edi,eax']+guard(4)
                a += ['mov [ebp-56],edi']
            a += ['mov edi,[ebp-52]']+read_reg(args[1])
            lock='lock ' if x['locked'] else ''
            a += [f'{lock}add dword ptr [edi],eax']+flags_capture()+flags_merge()
            continue
        if op=='bswap':
            a += read_reg(args[0])+['xchg al,ah','rol eax,16','xchg al,ah']+write_reg(args[0]);continue
        if op in ('xadd','cmpxchg'):
            slot=slots[at];mem,src=args
            a += address(mem,x)+guard(4,True)+[f'mov [ebp+{slot+4}],edi']
            a += read(mem,x)+['mov [ebp-52],eax']
            if op=='xadd':
                a += read_reg(src,'ecx')+['mov eax,[ebp-52]']+write_reg(src)
                a += ['add eax,ecx']+flags_capture()+[f'mov [ebp+{slot+8}],eax']
            else:
                a += [f'mov eax,[ebp+{W["eax"]}]','mov edx,[ebp-52]','cmp eax,edx']+flags_capture()
                a += [f'jne cmp_failed{at}']+read_reg(src)+[f'jmp cmp_value{at}',f'cmp_failed{at}:',
                      'mov eax,[ebp-52]',f'mov [ebp+{W["eax"]}],eax',f'cmp_value{at}:',f'mov [ebp+{slot+8}],eax']
            a += [f'mov dword ptr [ebp+{slot}],1']+flags_merge();continue
        if op in ('mov','movzx','movsx'):
            dst,src=args
            if dst['kind']=='mem':
                slot=slots[at];a += address(dst,x)+guard(dst['width'],True)
                a += [f'mov [ebp+{slot+4}],edi']+read(src,x)
                a += [f'mov [ebp+{slot+8}],eax',f'mov dword ptr [ebp+{slot}],1']
            else:
                if x.get('prevalidated_atomic_kill'):
                    # No guard or recoverable side exit after the atomic write.
                    # The address was admitted before ADD and IF remains clear.
                    a += ['mov edi,[ebp-56]','mov eax,[edi]']
                else:a += read(src,x)
                if op=='movsx':a += [f'movsx eax,{"al" if src["width"]==1 else "ax"}']
                elif op=='movzx' and src['width']<4:a += [f'and eax,{(1<<(src["width"]*8))-1}']
                a += write_reg(dst)
            continue
        if op=='lea':a += address(args[1],x,'edi')+['mov eax,edi']+write_reg(args[0]);continue
        if op=='pop':
            a += read(dict(kind='mem',base='esp',index='',scale=1,disp=0,width=4),x)
            if args[0]['family']!='esp':a += [f'add dword ptr [ebp+{W["esp"]}],4']
            a += write_reg(args[0]);continue
        if op in ALU:
            dst=args[0];width=dst['width'];reg={1:'al',2:'ax',4:'eax'}[width]
            # CMP/TEST read a memory destination without publishing a write.
            # This also keeps the alias/cold checks for earlier journal writes.
            a += read(dst,x) if dst['kind']=='mem' else read_reg(dst)
            if op in ('shld','shrd'):
                a += read_reg(args[1],'edx')
                count=str(args[2]['value']) if args[2]['kind']=='imm' else 'cl'
                if count=='cl':a += [f'mov ecx,[ebp+{W["ecx"]}]']
                a += flags_load()+[f'{op} {reg},{"dx" if width==2 else "edx"},{count}']
            elif len(args)>1:
                src=args[1]
                if src['kind']=='imm':value=str(src['value'] if src['value']<0x80000000 else src['value']-0x100000000)
                elif src['kind']=='reg':
                    a += read_reg(src,'ecx');value='cl' if op in ('shl','sal','shr','sar','rol','ror','rcl','rcr') else {1:'cl',2:'cx',4:'ecx'}[width]
                else:
                    a += ['mov [ebp-48],eax']+read(src,x,'ecx')+['mov eax,[ebp-48]'];value={1:'cl',2:'cx',4:'ecx'}[width]
                a += flags_load()+[f'{op} {reg},{value}']
            else:a += flags_load()+[f'{op} {reg}']
            if op!='not':a += flags_capture()
            if op not in ('cmp','test'):a += write_reg(dst)
            if op!='not':a += flags_merge()
            continue
        if op=='ret':
            a += read(dict(kind='mem',base='esp',index='',scale=1,disp=0,width=4),x)
            label=exit_label('ret',imm=args[0]['value'] if args else 0);a += ['jmp '+label];continue
        if op in ('call','jmp') or op.startswith('j'):
            arg=args[0]
            if op=='call':
                a += ([f'lea eax,[ebx+{arg["value"]}]'] if arg['kind']=='imm' else read(arg,x))+['mov [ebp+36],eax']
                a += [f'lea eax,[ebx+{at+x["size"]}]','mov [ebp+40],eax']
                label=exit_label('call');a += ['jmp '+label]
            elif arg['kind']=='imm':
                # Re-enter the detour only after publishing this iteration's
                # journal. Otherwise a back edge could reuse deferred writes.
                target=arg['value'];label=f'i{target}' if target in starts and target>at else exit_label('jump',target)
                if op=='jmp':a += ['jmp '+label]
                else:
                    a += flags_load()
                    if op in ('jecxz','jcxz'):
                        a += [f'mov ecx,[ebp+{W["ecx"]}]',f'jecxz short_cx{at}',f'jmp cx_continue{at}',f'short_cx{at}: jmp {label}',f'cx_continue{at}:']
                    else:a += [f'{op} {label}']
            else:
                a += read(arg,x)+['mov [ebp+36],eax']
                # Windows ABI windows retain SP or pop a static number of slots.
                delta=sum(4 for y in ir if y['rva']<at and y['op']=='pop')
                label=exit_label('indirect_jump',imm=4+delta);a += ['jmp '+label]
            continue
        raise ValueError('Unhandled IR instruction '+op)
    a += ['jmp '+exit_label('jump',plan['rva']+plan['window_size'])]
    def commit_and_restore(kind):
        code=[]
        for n,(at,width) in enumerate(writes):
            slot=slots[at];label=f'commit_skip{len(code)}_{len(a)}_{n}'
            code += [f'cmp dword ptr [ebp+{slot}],0',f'je {label}',f'mov edi,[ebp+{slot+4}]',f'mov eax,[ebp+{slot+8}]',
                     f'mov { {1:"byte",2:"word",4:"dword"}[width] } ptr [edi],{ {1:"al",2:"ax",4:"eax"}[width] }',label+':']
        for name,off in d.SAVED.items():
            if name!='esp':code += [f'mov eax,[ebp+{W[name]}]',f'mov [ebp+{off}],eax']
        code += [f'mov eax,[ebp+{WF}]','mov [ebp+32],eax']
        if kind not in ('call','indirect_jump'):code += [f'mov eax,[ebp+{W["esp"]}]','mov [ebp+40],eax']
        code += ['mov esp,ebp','popad','popfd']
        if kind not in ('call','indirect_jump'):code += ['lea esp,[esp+4]','pop esp']
        return code
    for label,kind,target,imm in exits:
        a += [label+':']+commit_and_restore(kind)
        if kind=='jump':a += [f'jmp {target}']
        elif kind=='ret':a += [f'ret {imm}' if imm else 'ret']
        elif kind=='call':a += ['ret']
        else:a += [f'ret {imm}']
    a += ['cold:']+restore(plan)+['mov esp,ebp','popad','popfd','lea esp,[esp+8]',f'jmp {plan["rva"]}']
    # Cold path POPFD leaves SP at oldSP-8; discarding both placeholders restores
    # the exact original stack. No work-frame state or journal write escapes.
    binary=d.asm(';'.join(a),rva)
    anchor=next(i for i in d.MD.disasm(binary,rva) if i.mnemonic=='pop' and i.op_str=='ebx').address
    needle=b'\x81\xeb\x78\x56\x34\x12';assert binary.count(needle)==1
    return binary.replace(needle,b'\x81\xeb'+struct.pack('<I',anchor))
