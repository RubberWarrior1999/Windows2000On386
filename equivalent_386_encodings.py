"""Documented PE32 scalar encodings with identical operations/EA/segments.

No semantic aliases that change flags (INC vs ADD, NOT vs XOR, etc.). No added
redundant prefixes. 16/32-bit addressing, ModR/M/SIB and immediate widths are
enumerated; application still needs relocation, layout and timing validation.
"""
import collections,struct
import direct_386_backend as d
from capstone.x86_const import *
GPR32=('eax','ecx','edx','ebx','esp','ebp','esi','edi');GPR16=('ax','cx','dx','bx','sp','bp','si','di')
SEG={0x26:'es',0x2e:'cs',0x36:'ss',0x3e:'ds',0x64:'fs',0x65:'gs'};SEG_BYTE={v:k for k,v in SEG.items()}
PREFIX={0xf0,0xf2,0xf3,0x66,0x67}|set(SEG)
OPS={'lea','add','sub','inc','dec','and','or','xor','not','neg','xchg','cmp','mov'}
GROUP={'add':0,'or':1,'adc':2,'sbb':3,'and':4,'sub':5,'xor':6,'cmp':7}

def prefix_split(raw):
    n=0
    while n<len(raw) and raw[n] in PREFIX:n+=1
    return raw[:n],raw[n:]

def default_segment(base):return 'ss' if base in ('ebp','esp','bp') else 'ds'
def coefficients(i,m):
    c=collections.Counter()
    if m.base:c[i.reg_name(m.base)]+=1
    if m.index:c[i.reg_name(m.index)]+=m.scale
    return dict(c)

def signature(i):
    op=i.mnemonic.removeprefix('lock ');oper=[];width=i.operands[0].size if i.operands else 4
    for o in i.operands:
        if o.type==X86_OP_REG:oper.append(('reg',i.reg_name(o.reg),o.size))
        elif o.type==X86_OP_IMM:oper.append(('imm',o.imm&((1<<(8*width))-1)))
        elif o.type==X86_OP_MEM:
            m=o.mem;base=i.reg_name(m.base) if m.base else '';seg=i.reg_name(m.segment) if m.segment else default_segment(base)
            oper.append(('mem',o.size,i.addr_size,tuple(sorted(coefficients(i,m).items())),m.disp&((1<<(8*i.addr_size))-1),'ignored' if op=='lea' else seg))
        else:return None
    if op=='xchg':oper.sort(key=repr)
    return op,0xf0 in i.prefix,tuple(oper)

def addresses(i,regfield):
    m=next(o.mem for o in i.operands if o.type==X86_OP_MEM);want=coefficients(i,m);bits=i.addr_size*8;mask=(1<<bits)-1;disp=m.disp&mask
    signed=disp-(1<<bits) if disp&(1<<(bits-1)) else disp
    result=[]
    if bits==32:
        shapes=[]
        for base in ('',)+GPR32:
            c={} if not base else {base:1}
            if c==want and base!='esp':shapes.append((base,None,None,False))
            for index in ('',)+tuple(r for r in GPR32 if r!='esp'):
                for scale in (1,2,4,8):
                    c=collections.Counter()
                    if base:c[base]+=1
                    if index:c[index]+=scale
                    if dict(c)==want:shapes.append((base,index,scale,True))
        for base,index,scale,sib in shapes:
            if not base:modes=[(0,4)]
            else:modes=([(0,0)] if disp==0 and base!='ebp' else [])+([(1,1)] if -128<=signed<=127 else [])+[(2,4)]
            for mod,ds in modes:
                rm=4 if sib else GPR32.index(base) if base else 5
                code=bytes([(mod<<6)|(regfield<<3)|rm])
                if sib:code+=bytes([({1:0,2:1,4:2,8:3}[scale]<<6)|((GPR32.index(index) if index else 4)<<3)|(GPR32.index(base) if base else 5)])
                code+=int(disp&((1<<(8*ds))-1)).to_bytes(ds,'little') if ds else b''
                result.append((code,default_segment(base)))
    elif bits==16:
        shapes=(('bx','si'),('bx','di'),('bp','si'),('bp','di'),('si',),('di',),('bp',),('bx',),())
        for rm,names in enumerate(shapes):
            if dict(collections.Counter(names))!=want:continue
            if not names:modes=[(0,2)];rm=6
            else:modes=([(0,0)] if disp==0 and names!=('bp',) else [])+([(1,1)] if -128<=signed<=127 else [])+[(2,2)]
            for mod,ds in modes:
                result.append((bytes([(mod<<6)|(regfield<<3)|rm])+(disp&((1<<(8*ds))-1)).to_bytes(ds,'little') if ds else bytes([(mod<<6)|(regfield<<3)|rm]),'ss' if 'bp' in names else 'ds'))
    return result

def variants(raw,rva=0):
    i=next(d.MD.disasm(raw,rva),None)
    if i is None or i.size!=len(raw):return []
    op=i.mnemonic.removeprefix('lock ')
    if op not in OPS:return []
    pref,body=prefix_split(raw);candidates={raw};mem=next((o for o in i.operands if o.type==X86_OP_MEM),None)
    if mem is not None and i.modrm_offset:
        m=mem.mem;oldseg=i.reg_name(m.segment) if m.segment else default_segment(i.reg_name(m.base) if m.base else '')
        mo=i.modrm_offset;reg=(i.modrm>>3)&7;old_end=mo+1+(1 if i.addr_size==4 and i.modrm&7==4 else 0)+i.disp_size
        opcode=raw[len(pref):mo];suffix=raw[old_end:]
        plain=bytes(x for x in pref if x not in SEG)
        for addr,newseg in addresses(i,reg):
            prefixes=[pref]
            if op=='lea' or newseg==oldseg:prefixes.append(plain)
            elif not any(x in SEG for x in pref):prefixes.append(plain+bytes([SEG_BYTE[oldseg]]))
            for prefix in prefixes:candidates.add(prefix+opcode+addr+suffix)
    if i.operands and all(o.type==X86_OP_REG for o in i.operands) and 0xf0 not in pref:
        if len(i.operands)==2 and i.modrm_offset and body[0] in (0x00,0x01,0x02,0x03,0x08,0x09,0x0a,0x0b,0x20,0x21,0x22,0x23,0x28,0x29,0x2a,0x2b,0x30,0x31,0x32,0x33,0x38,0x39,0x3a,0x3b,0x88,0x89,0x8a,0x8b):
            candidates.add(pref+bytes([body[0]^2,0xc0|((i.modrm&7)<<3)|((i.modrm>>3)&7)]))
        if op in ('inc','dec') and len(i.operands)==1 and i.operands[0].size in (2,4):
            reg=i.reg_name(i.operands[0].reg);number=(GPR16 if i.operands[0].size==2 else GPR32).index(reg)
            candidates.add(pref+bytes([(0x40 if op=='inc' else 0x48)+number]));candidates.add(pref+bytes([0xff,0xc0|((op=='dec')<<3)|number]))
        if op=='xchg' and len(i.operands)==2 and i.operands[0].size in (2,4):
            names=[i.reg_name(o.reg) for o in i.operands];registers=GPR16 if i.operands[0].size==2 else GPR32
            if registers[0] in names:
                other=names[1] if names[0]==registers[0] else names[0];candidates.add(pref+bytes([0x90+registers.index(other)]))
                candidates.add(pref+bytes([0x87,0xc0|registers.index(other)]))
    if len(i.operands)==2 and i.operands[1].type==X86_OP_IMM and op in GROUP:
        width=i.operands[0].size;value=i.operands[1].imm&((1<<(8*width))-1);sv=value-(1<<(8*width)) if value&(1<<(8*width-1)) else value
        forms=[]
        if mem is not None:forms=addresses(i,GROUP[op])
        elif i.operands[0].type==X86_OP_REG:
            reg=i.reg_name(i.operands[0].reg);registers=GPR16 if width==2 else GPR32
            if reg in registers:forms=[(bytes([0xc0|(GROUP[op]<<3)|registers.index(reg)]),'')]
        for address,_ in forms:
            if width==1:candidates.add(pref+bytes([0x80])+address+bytes([value]))
            elif width in (2,4):
                candidates.add(pref+bytes([0x81])+address+value.to_bytes(width,'little'))
                if -128<=sv<=127:candidates.add(pref+bytes([0x83])+address+bytes([value&255]))
        if i.operands[0].type==X86_OP_REG and i.reg_name(i.operands[0].reg) in ('al','ax','eax'):
            opcode=(GROUP[op]<<3)|(4 if width==1 else 5);candidates.add(pref+bytes([opcode])+value.to_bytes(width,'little'))
    wanted=signature(i);result=[]
    for raw2 in candidates:
        if raw2==raw or len(raw2)>15:continue
        j=next(d.MD.disasm(raw2,rva),None)
        if j is None or j.size!=len(raw2) or signature(j)!=wanted:continue
        result.append(dict(bytes=raw2.hex(),size=len(raw2),asm=j.mnemonic+' '+j.op_str,disp_offset=j.disp_offset,disp_size=j.disp_size,
            imm_offset=j.imm_offset,imm_size=j.imm_size,bytes_saved=len(raw)-len(raw2),execution_cost='Requires measurement; length is not a cycle estimate'))
    return sorted(result,key=lambda x:(x['size'],x['bytes']))
