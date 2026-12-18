"""Forward liveness proofs for XADD's old-value register, including aliases.

No call/ABI guesses: every normal path must kill the full old value before any
read, escape, or potential synchronous exception. A separate straight-line
class handles memory-load kills with up-front page admission in the emitter.
"""
import collections
import rewrite_blocks_386 as b
import direct_386_backend as d
from capstone import CS_GRP_JUMP,CS_GRP_CALL,CS_GRP_RET
from capstone.x86_const import X86_OP_REG,X86_OP_MEM,X86_OP_IMM

REGOPS=b.ALU|{'mov','movzx','movsx','lea','nop','xchg'}

def family(name):return b.FAMILIES.get(name,(name,0))[0]
def kills(i,source):
    if not i.operands:return False
    dst=i.operands[0]
    if dst.type!=X86_OP_REG or i.reg_name(dst.reg)!=source or dst.size!=4:return False
    op=i.mnemonic
    if op in ('xor','sub') and len(i.operands)==2:
        rhs=i.operands[1]
        if rhs.type==X86_OP_REG and i.reg_name(rhs.reg)==source and rhs.size==4:return True
    if op in ('and','or') and len(i.operands)==2 and i.operands[1].type==X86_OP_IMM:
        value=i.operands[1].imm&0xffffffff
        if (op=='and' and value==0) or (op=='or' and value==0xffffffff):return True
    reads,_=i.regs_access()
    return op in ('mov','movzx','movsx','lea') and source not in {family(i.reg_name(r)) for r in reads}

def strict_proof(p,x):
    source=x['source_register'];start=x['rva']+x['size'];page=x['rva']&~4095
    seen={};active=set();kills_at=set();failure=[]
    def walk(at,depth=0):
        if at in seen:return seen[at]
        if depth>64 or len(seen)>128 or (at&~4095)!=page:
            failure.append('Unbounded path or code-page change before full overwrite');return False
        if at in active:failure.append('Cycle before full overwrite');return False
        i=next(d.MD.disasm(p.get_data(at,15),at),None)
        if not i:failure.append('Instruction boundary unavailable');return False
        if (at+i.size-1)&~4095!=page:failure.append('Instruction fetch page boundary');return False
        try:ir=b.instruction(i,p)
        except ValueError as ex:failure.append(str(ex));return False
        # LEA is address arithmetic; all other memory operands may fault.
        if any(o.type==X86_OP_MEM for o in i.operands) and i.mnemonic!='lea':
            failure.append('Potential memory fault before overwrite');return False
        if kills(i,source):seen[at]=True;kills_at.add(at);return True
        reads,writes=i.regs_access()
        if source in {family(i.reg_name(r)) for r in reads}:
            failure.append('Old value is read');return False
        if source in {family(i.reg_name(r)) for r in writes}:
            failure.append('Partial or input-dependent overwrite');return False
        if i.mnemonic.startswith(('ret','call','int','loop')) or i.mnemonic not in REGOPS and not i.mnemonic.startswith('j'):
            failure.append('Call, return, unsupported opcode, or escape before overwrite');return False
        if i.mnemonic=='bswap':failure.append('386-incompatible instruction before overwrite');return False
        if any(o.type==X86_OP_REG and i.reg_name(o.reg)=='esp' for o in i.operands[:1]) and i.mnemonic not in ('cmp','test'):
            failure.append('Stack reassignment before overwrite');return False
        active.add(at)
        if i.group(CS_GRP_JUMP):
            if not i.operands or i.operands[0].type!=X86_OP_IMM:ok=False;failure.append('Indirect branch')
            else:
                target=i.operands[0].imm
                ok=walk(target,depth+1)
                if i.mnemonic!='jmp':ok=walk(at+i.size,depth+1) and ok
        else:ok=walk(at+i.size,depth+1)
        active.remove(at);seen[at]=ok;return ok
    passed=walk(start)
    decoded=[]
    for at in sorted(seen):
        i=next(d.MD.disasm(p.get_data(at,15),at));decoded.append(dict(rva=at,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str))
    return dict(proved=passed,kind='all_paths_nonfaulting_full_kill',source_register=source,
                kill_rvas=sorted(kills_at),instructions=decoded,reasons=sorted(set(failure)))

def expression_for_kill(p,x):
    """Find a first memory read that fully overwrites the old-value register.

    Its EA must be computable from original GPRs and module relocations, without
    reading XADD's old value or depending on XADD's flags. The emitter validates
    this EA before the atomic write, then keeps IF clear through the final load.
    """
    source=x['source_register'];regs={r:['reg',r] for r in d.SAVED};at=x['rva']+x['size'];steps=[];page=x['rva']&~4095
    def value(o,ins):
        if o['kind']=='reg':
            if o['width']!=4:return ['unknown','partial-register expression']
            return regs[o['family']]
        if o['kind']=='imm':return ['const',o['value'],ins['rva']+ins['imm_offset'] in ins['relocations']]
        expr=['const',o['disp'],ins['rva']+ins['disp_offset'] in ins['relocations']]
        if o['base']:expr=['add',expr,regs[o['base']]]
        if o['index']:expr=['add',expr,['shl',regs[o['index']],{1:0,2:1,4:2,8:3}[o['scale']]]]
        return expr
    for _ in range(24):
        i=next(d.MD.disasm(p.get_data(at,15),at),None)
        if not i or (at+i.size-1)&~4095!=page:return None
        try:ins=b.instruction(i,p)
        except ValueError:return None
        if i.mnemonic.startswith(('j','call','ret','loop','int')) or i.mnemonic=='bswap':return None
        reads,writes=i.regs_access()
        if kills(i,source) and any(o.type==X86_OP_MEM for o in i.operands):
            if i.mnemonic!='mov' or len(ins['args'])!=2 or ins['args'][1]['kind']!='mem' or ins['args'][1]['width']!=4:return None
            expr=value(ins['args'][1],ins)
            def valid(e):
                if e[0]=='unknown' or e==['reg',source]:return False
                return all(valid(x) for x in e[1:] if isinstance(x,list))
            if not valid(expr):return None
            return dict(proved=True,kind='guarded_straight_line_memory_kill',source_register=source,
                        kill_rva=at,end_rva=at+i.size,kill_bytes=i.bytes.hex(),address_expression=expr,
                        prelude=steps,kill_ir=ins)
        if source in {family(i.reg_name(r)) for r in reads} or source in {family(i.reg_name(r)) for r in writes}:return None
        if any(o.type==X86_OP_MEM for o in i.operands) and i.mnemonic!='lea':return None
        if ins['op'] not in REGOPS:return None
        args=ins['args']
        if args and args[0].get('family')=='esp':return None
        if args and args[0]['kind']=='reg' and ins['op'] not in ('cmp','test'):
            dst=args[0]
            if dst['width']!=4:return None
            r=dst['family'];op=ins['op']
            if op in ('mov','lea'):regs[r]=value(args[1],ins)
            elif op in ('add','sub','and','or','xor'):regs[r]=[op,regs[r],value(args[1],ins)]
            elif op in ('inc','dec'):regs[r]=['add' if op=='inc' else 'sub',regs[r],['const',1,False]]
            elif op in ('not','neg'):regs[r]=[op,regs[r]]
            elif op in ('shl','shr','sar','rol','ror') and args[1]['kind']=='imm':regs[r]=[op,regs[r],args[1]['value']]
            else:regs[r]=['unknown','Flags/data-dependent expression']
        steps.append(ins);at+=i.size
    return None

def analyze(p,x):
    if x['op']!='xadd' or 'memory' not in x or x['size']<3:return dict(proved=False,reasons=['Unsupported XADD form'])
    strict=strict_proof(p,x)
    if strict['proved']:return strict
    memory=expression_for_kill(p,x)
    return memory if memory else strict

def make_plan(p,x,proof,forbidden=(),start=None):
    at=x['rva'];first=next(d.MD.disasm(p.get_data(at,15),at));args=[b.operand(first,o) for o in first.operands]
    begin=at if start is None else start
    native=dict(rva=at,size=x['size'],bytes=x['bytes'],op='native_add_dead',args=args,
                relocations=[],disp_offset=first.disp_offset,imm_offset=0,proof=proof,locked=first.mnemonic.startswith('lock '))
    rel=[e.rva for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for e in block.entries if e.type==3]
    native['relocations']=[r for r in rel if at<=r and r+4<=at+x['size']]
    if proof['kind']=='guarded_straight_line_memory_kill':end=proof['end_rva']
    else:
        end=at+x['size']
        while end-at<5:
            i=next(d.MD.disasm(p.get_data(end,15),end),None)
            if not i:raise ValueError('No detour window')
            end+=i.size
    # Validate boundaries/entries with the original instruction temporarily
    # represented as one accepted scalar operation, then decode its suffix.
    _,_,direct,fixed,_=b.index_image(p)
    if (begin&~4095)!=((end-1)&~4095):raise ValueError('Cross-page XADD window')
    patch_end=begin
    while patch_end-begin<5 or patch_end<at+x['size']:
        i=next(d.MD.disasm(p.get_data(patch_end,15),patch_end),None)
        if not i:raise ValueError('No detour prefix')
        patch_end+=i.size
    if any(begin<t<patch_end for t in fixed):raise ValueError('Interior fixed entry')
    if any(begin<t<patch_end and any(not(begin<=src<end) for src in origins) for t,origins in direct.items()):raise ValueError('Interior external branch')
    if any(begin<right and patch_end>left for left,right in forbidden):raise ValueError('Existing detour overlap')
    ir=[];cursor=begin
    while cursor<at:
        i=next(d.MD.disasm(p.get_data(cursor,15),cursor),None)
        if not i or cursor+i.size>at:raise ValueError('Prefix boundary')
        pre=b.instruction(i,p)
        if pre['op'] not in REGOPS or pre['op']=='xchg' or (pre['args'] and pre['args'][0]['kind']=='mem'):raise ValueError('Prefix side effect/control transfer')
        ir.append(pre);cursor+=i.size
    ir.append(native);cursor=at+x['size']
    while cursor<end:
        i=next(d.MD.disasm(p.get_data(cursor,15),cursor),None)
        if not i or cursor+i.size>end:raise ValueError('XADD suffix boundary')
        decoded=b.instruction(i,p)
        if proof['kind']=='guarded_straight_line_memory_kill' and cursor==proof['kill_rva']:decoded['prevalidated_atomic_kill']=True
        ir.append(decoded);cursor+=i.size
    guards=[]
    if proof['kind']=='all_paths_nonfaulting_full_kill':
        for i in proof['instructions']:
            raw=bytes.fromhex(i['bytes']);rva=i['rva']
            guards.append(dict(rva=rva,window_bytes=i['bytes'],relocations=[r for r in rel if rva<=r and r+4<=rva+len(raw)],original_base=p.OPTIONAL_HEADER.ImageBase))
    return dict(rva=begin,window_size=end-begin,patch_size=patch_end-begin,window_bytes=p.get_data(begin,end-begin).hex(),original_base=p.OPTIONAL_HEADER.ImageBase,
                relocations=[r for r in rel if begin<=r and r+4<=end],ir=ir,op='native_add',proof=proof,
                optimized_instruction_rvas=[at],extra_guards=guards)
