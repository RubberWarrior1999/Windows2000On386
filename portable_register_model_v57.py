"""Independent decoded USE32 register semantics for generic synthesis proofs."""
def execute(raw,initial,z,cs,flags=None):
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True;regs=dict(initial)
    names=['CF','PF','AF','ZF','SF','OF'];flags=dict(flags or {n:z.Bool('initial_'+n) for n in names});undefined=set()
    def read(ins,operand):
        if operand.type==cs.x86.X86_OP_IMM:return z.BitVecVal(operand.imm&0xffffffff,32)
        assert operand.type==cs.x86.X86_OP_REG and operand.size==4,'Memory/partial-width operations need a distinct model'
        return regs[ins.reg_name(operand.reg)]
    def parity(value):
        bit=z.Extract(0,0,value)==1
        for i in range(1,8):bit=z.Xor(bit,z.Extract(i,i,value)==1)
        return z.Not(bit)
    def arithmetic(x,y,r,subtract):
        sx=z.Extract(31,31,x)==1;sy=z.Extract(31,31,y)==1;sr=z.Extract(31,31,r)==1
        flags.update(CF=z.ULT(x,y) if subtract else z.ULT(r,x),PF=parity(r),AF=z.Extract(4,4,x^y^r)==1,ZF=r==0,SF=sr,
            OF=z.And(sx!=sy if subtract else sx==sy,sr!=sx));undefined.clear()
    for ins in md.disasm(raw,0):
        op=ins.mnemonic;a=ins.operands;dst=ins.reg_name(a[0].reg) if a and a[0].type==cs.x86.X86_OP_REG else None
        if op=='mov':regs[dst]=read(ins,a[1])
        elif op=='lea':
            assert a[0].size==4 and a[1].type==cs.x86.X86_OP_MEM
            m=a[1].mem;value=z.BitVecVal(m.disp&0xffffffff,32)
            if m.base:value+=regs[ins.reg_name(m.base)]
            if m.index:value+=regs[ins.reg_name(m.index)]*m.scale
            regs[dst]=value
        elif op=='xchg':
            assert all(o.type==cs.x86.X86_OP_REG and o.size==4 for o in a)
            other=ins.reg_name(a[1].reg);regs[dst],regs[other]=regs[other],regs[dst]
        elif op in ['add','sub','cmp','neg']:
            x=read(ins,a[0]);y=read(ins,a[1]) if len(a)>1 else x
            if op=='neg':x=z.BitVecVal(0,32)
            r=x-y if op in ['sub','cmp','neg'] else x+y;arithmetic(x,y,r,op!='add')
            if op!='cmp':regs[dst]=r
        elif op=='imul':
            assert len(a)==3
            full=z.SignExt(32,read(ins,a[1]))*z.SignExt(32,read(ins,a[2]));low=z.Extract(31,0,full);regs[dst]=low
            flags['CF']=flags['OF']=full!=z.SignExt(32,low)
            for n in ['PF','AF','ZF','SF']:flags[n]=z.Bool('undefined_'+n+'_'+str(ins.address));undefined.add(n)
        elif op in ['shl','sal']:
            x=read(ins,a[0]);count=a[1].imm&31
            if count:
                r=x<<count;regs[dst]=r;flags.update(CF=z.Extract(32-count,32-count,x)==1,PF=parity(r),ZF=r==0,SF=z.Extract(31,31,r)==1)
                flags['AF']=z.Bool('undefined_AF_'+str(ins.address));undefined.add('AF')
                if count==1:flags['OF']=z.Xor(flags['SF'],flags['CF']);undefined.discard('OF')
                else:flags['OF']=z.Bool('undefined_OF_'+str(ins.address));undefined.add('OF')
        else:raise ValueError('Unsupported decoded instruction '+op)
    return dict(regs=regs,flags=flags,undefined=undefined)
