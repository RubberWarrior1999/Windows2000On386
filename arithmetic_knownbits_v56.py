"""Portable conservative known bits and complete-width integer multiplication.

No project offsets, no disk writes, no CPU selection or memory substitution.
Unknown reads/calls and unsupported operations lose information, never acquire
a guessed constant. Full-state equivalence still needs an independent solver.
"""
from collections import deque

GPRS=('eax','ecx','edx','ebx','esp','ebp','esi','edi')
INDEX={name:n for n,name in enumerate(GPRS)}
ALIASES={name:(n,0,32) for n,name in enumerate(GPRS)}
for n,name in enumerate(['ax','cx','dx','bx','sp','bp','si','di']):ALIASES[name]=(n,0,16)
for n,name in enumerate(['al','cl','dl','bl']):ALIASES[name]=(n,0,8)
for n,name in enumerate(['ah','ch','dh','bh']):ALIASES[name]=(n,8,8)
TOP=((0,0),)*8

def constant(value,width=32):
    mask=(1<<width)-1;return value&mask,mask
def known(pair,width):return pair[1]&((1<<width)-1)==(1<<width)-1
def join(a,b):
    if a is None:return b
    return tuple(((x[0]&mask),mask) for x,y in zip(a,b) for mask in [x[1]&y[1]&~(x[0]^y[0])&0xffffffff])
def read_reg(state,name):
    if name not in ALIASES:return (0,0)
    n,shift,width=ALIASES[name];mask=(1<<width)-1;v,k=state[n]
    return (v>>shift)&mask,(k>>shift)&mask
def write_reg(state,name,pair):
    if name not in ALIASES:return state
    n,shift,width=ALIASES[name];field=((1<<width)-1)<<shift;v,k=state[n];nv,nk=pair
    out=list(state);out[n]=((v&~field)|((nv<<shift)&field),(k&~field)|((nk<<shift)&field))
    return tuple(out)
def signed(value,width):return value-(1<<width) if value&(1<<(width-1)) else value
def full_product(a,b,width,is_signed=False):
    mask=(1<<width)-1;a&=mask;b&=mask
    return ((signed(a,width)*signed(b,width)) if is_signed else a*b)&((1<<(2*width))-1)

def operand(i,o,state,width=None):
    # Capstone operand kinds are stable architecture constants: REG=1, IMM=2.
    width=width or o.size*8
    if o.type==1:return read_reg(state,i.reg_name(o.reg))
    if o.type==2:return constant(o.imm,width)
    return (0,0)

def multiplication(i,state):
    if i.mnemonic not in ['mul','imul']:return None
    ops=i.operands
    if not ops or any(o.type==3 for o in ops):return dict(resolved=False,reason='MEMORY_OPERAND_ACCESS_MUST_BE_RETAINED')
    width=ops[0].size*8
    if width not in [8,16,32]:return dict(resolved=False,reason='UNSUPPORTED_WIDTH')
    if len(ops)==1:
        a=read_reg(state,{8:'al',16:'ax',32:'eax'}[width]);b=operand(i,ops[0],state,width)
    elif len(ops)==2:a=operand(i,ops[0],state,width);b=operand(i,ops[1],state,width)
    elif len(ops)==3:a=operand(i,ops[1],state,width);b=operand(i,ops[2],state,width)
    else:return dict(resolved=False,reason='UNSUPPORTED_MULTIPLY_FORM')
    all_known=known(a,width) and known(b,width)
    annihilator=known(a,width) and a[0]==0 or known(b,width) and b[0]==0
    product=full_product(a[0],b[0],width,i.mnemonic=='imul') if all_known else 0 if annihilator else None
    return dict(resolved=product is not None,width=width,result_width=2*width,implicit=len(ops)==1,signed=i.mnemonic=='imul',
        operands=[a[0] if known(a,width) else None,b[0] if known(b,width) else None],
        known_operand_bits=[a[1],b[1]],product=product,reason='KNOWN_OPERANDS' if all_known else 'ZERO_ANNIHILATOR' if annihilator else 'UNKNOWN_INPUT')

def transfer(i,state):
    op=i.mnemonic;ops=i.operands
    def write(pair):return write_reg(state,i.reg_name(ops[0].reg),pair) if ops and ops[0].type==1 else state
    if op.startswith('call') or op in ['int','sysenter','syscall']:return TOP
    if op.startswith('loop'):
        counter='cx' if i.addr_size==2 else 'ecx';width=16 if counter=='cx' else 32;pair=read_reg(state,counter)
        return write_reg(state,counter,constant(pair[0]-1,width) if known(pair,width) else (0,0))
    if op in ['cmp','test','nop'] or op.startswith(('j','ret')):return state
    product=multiplication(i,state)
    if product:
        width=product.get('width',ops[0].size*8);value=product.get('product');pair=constant(value or 0,width) if value is not None else (0,0)
        if len(ops)>1:return write(pair)
        if width==8:return write_reg(state,'ax',constant(value,16) if value is not None else (0,0))
        low,high=('ax','dx') if width==16 else ('eax','edx')
        state=write_reg(state,low,pair)
        return write_reg(state,high,constant(value>>width,width) if value is not None else (0,0))
    if op in ['mov','movzx','movsx'] and len(ops)==2 and ops[0].type==1:
        width=ops[0].size*8;sw=ops[1].size*8;v,k=operand(i,ops[1],state)
        if sw<width and op=='movzx':k|=((1<<width)-1)^((1<<sw)-1)
        if sw<width and op=='movsx' and k&(1<<(sw-1)):
            high=((1<<width)-1)^((1<<sw)-1);k|=high
            if v&(1<<(sw-1)):v|=high
        return write((v,k))
    if op=='lea' and len(ops)==2:
        bits=i.addr_size*8;mask=(1<<bits)-1;mem=ops[1].mem;value=mem.disp&mask
        for rid,scale in [(mem.base,1),(mem.index,mem.scale)]:
            if rid:
                pair=read_reg(state,i.reg_name(rid))
                if not known(pair,bits):return write((0,0))
                value+=pair[0]*scale
        return write(constant(value&mask,ops[0].size*8))
    if op in ['cbw','cwde','cwd','cdq']:
        src,dst,width,target={'cbw':('al','ax',8,16),'cwde':('ax','eax',16,32),'cwd':('ax','dx',16,16),'cdq':('eax','edx',32,32)}[op]
        v,k=read_reg(state,src)
        if op in ['cwd','cdq']:return write_reg(state,dst,constant(-1 if v&(1<<(width-1)) else 0,target) if k&(1<<(width-1)) else (0,0))
        if k&(1<<(width-1)):
            high=((1<<target)-1)^((1<<width)-1);k|=high
            if v&(1<<(width-1)):v|=high
        return write_reg(state,dst,(v,k))
    if op=='xchg' and len(ops)==2 and all(o.type==1 for o in ops):
        a,b=[operand(i,o,state) for o in ops];out=write_reg(state,i.reg_name(ops[0].reg),b)
        return write_reg(out,i.reg_name(ops[1].reg),a)
    if op in ['and','or','xor','add','sub'] and len(ops)==2 and ops[0].type==1:
        width=ops[0].size*8;mask=(1<<width)-1;a,b=[operand(i,o,state,width) for o in ops]
        if op in ['xor','sub'] and ops[1].type==1 and ops[0].reg==ops[1].reg:return write(constant(0,width))
        if known(a,width) and known(b,width):
            v={'and':lambda:a[0]&b[0],'or':lambda:a[0]|b[0],'xor':lambda:a[0]^b[0],'add':lambda:a[0]+b[0],'sub':lambda:a[0]-b[0]}[op]()
            return write(constant(v,width))
        if op=='and':
            one=a[0]&a[1]&b[0]&b[1];zero=(a[1]&~a[0])|(b[1]&~b[0]);return write((one,(one|zero)&mask))
        if op=='or':
            one=(a[1]&a[0])|(b[1]&b[0]);zero=a[1]&~a[0]&b[1]&~b[0];return write((one&mask,(one|zero)&mask))
        if op=='xor':k=a[1]&b[1];return write(((a[0]^b[0])&k,k))
        if known(b,width) and b[0]==0:return write(a)
        return write((0,0))
    if op in ['not','neg','inc','dec'] and ops and ops[0].type==1:
        width=ops[0].size*8;v,k=operand(i,ops[0],state)
        if op=='not':return write(((~v)&k,k))
        if known((v,k),width):return write(constant(-v if op=='neg' else v+1 if op=='inc' else v-1,width))
        return write((0,0))
    if op in ['shl','sal','shr','sar','rol','ror'] and len(ops)==2 and ops[0].type==1:
        width=ops[0].size*8;mask=(1<<width)-1;v,k=operand(i,ops[0],state);amount=operand(i,ops[1],state)
        if amount[1]&31!=31:return write((0,0))
        n=amount[0]&31
        if op in ['rol','ror']:n%=width
        if not n:return state
        if n>=width:return write((0,0))
        if op in ['shl','sal']:return write(((v<<n)&mask,((k<<n)|((1<<n)-1))&mask))
        if op=='shr':return write((v>>n,(k>>n)|((mask<<(width-n))&mask)))
        if op=='sar':
            high=(mask<<(width-n))&mask;nv=v>>n;nk=k>>n
            if k&(1<<(width-1)):
                nk|=high
                if v&(1<<(width-1)):nv|=high
            return write((nv,nk))
        if op=='rol':return write((((v<<n)|(v>>(width-n)))&mask,((k<<n)|(k>>(width-n)))&mask))
        return write((((v>>n)|(v<<(width-n)))&mask,((k>>n)|(k<<(width-n)))&mask))
    # Partial unsupported writes kill only the destination family. Clearing
    # the whole family is conservative even when the instruction writes AL.
    try:written=i.regs_access()[1]
    except Exception:return TOP
    out=list(state)
    for reg in written:
        alias=ALIASES.get(i.reg_name(reg))
        if alias:out[alias[0]]=(0,0)
    return tuple(out)

def solve_blocks(blocks,successors,roots,max_updates=400000):
    incoming={root:TOP for root in roots if root in blocks};todo=deque(incoming);queued=set(todo);updates=0
    while todo:
        at=todo.popleft();queued.remove(at);state=incoming[at]
        for instruction in blocks[at]:state=transfer(instruction,state)
        updates+=1
        if updates>max_updates:return {},dict(complete=False,updates=updates,reason='FIXPOINT_BUDGET_EXHAUSTED_NO_CANDIDATE_APPROVED')
        for dest in successors.get(at,[]):
            if dest not in blocks:continue
            merged=join(incoming.get(dest),state)
            if incoming.get(dest)!=merged:
                incoming[dest]=merged
                if dest not in queued:todo.append(dest);queued.add(dest)
    return incoming,dict(complete=True,updates=updates,join='Intersect equal known bits over every modeled predecessor; roots and calls kill incoming assumptions')
