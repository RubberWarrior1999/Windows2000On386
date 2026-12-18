"""Same-size LEA -> register/immediate MOV families, no memory MOV generated."""
import json,struct
import direct_386_backend as d
import boolean_algebra_v43 as q
from capstone import CS_MODE_16
z=q.z;O=d.R/'reports/lea-mov-v52'
R32=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];R16=['ax','cx','dx','bx','sp','bp','si','di']
def decoder(mode):
    md=d.Cs(d.CS_ARCH_X86,d.CS_MODE_32 if mode==32 else CS_MODE_16);md.detail=True;return md
def regval(name,regs):
    if name in R32:return regs[R32.index(name)]
    return z.Extract(15,0,regs[R16.index(name)])
def lea_value(i,regs):
    m=i.operands[1].mem;bits=i.addr_size*8;value=q.BV(m.disp,bits)
    for reg,scale in [(m.base,1),(m.index,m.scale)]:
        if reg:value+=regval(i.reg_name(reg),regs)*scale
    width=i.operands[0].size*8
    return z.Extract(width-1,0,value) if width<bits else z.ZeroExt(width-bits,value) if width>bits else value
def replace(regs,dst,width,value):
    out=list(regs);out[dst]=value if width==32 else z.Concat(z.Extract(31,16,regs[dst]),value);return out
def alternatives(raw,mode=32,constant=None):
    md=decoder(mode);i=next(md.disasm(raw,0));assert i.mnemonic=='lea'
    width=i.operands[0].size*8;dst=(R32 if width==32 else R16).index(i.reg_name(i.operands[0].reg))
    prefix=b'\x66' if width!=mode else b'';options=[]
    for src in range(8):
        for opcode,mr in [(0x89,0xc0|(src<<3)|dst),(0x8b,0xc0|(dst<<3)|src)]:
            options.append(prefix+bytes([opcode,mr]))
        if width==32:
            options.append(prefix+b'\x0f\xb7'+bytes([0xc0|(dst<<3)|src]))
    regs=[z.BitVec(r,32) for r in R32];value=z.simplify(lea_value(i,regs))
    if z.is_bv_value(value):constant=value.as_long()
    if constant is not None:
        imm=int(constant&((1<<width)-1)).to_bytes(width//8,'little')
        options += [prefix+bytes([0xb8+dst])+imm,prefix+b'\xc7'+bytes([0xc0|dst])+imm]
    return [b for b in dict.fromkeys(options) if len(b)==len(raw)]
def prove(raw,new,mode=32,register_inputs=None,name='template'):
    md=decoder(mode);old=next(md.disasm(raw,0));ni=next(md.disasm(new,0));regs=register_inputs or [z.BitVec(r,32) for r in R32]
    assert ni.mnemonic in ['mov','movzx'] and all(o.type!=d.X86_OP_MEM for o in ni.operands)
    width=old.operands[0].size*8;dst=(R32 if width==32 else R16).index(old.reg_name(old.operands[0].reg))
    val=lea_value(old,regs);source=ni.operands[1]
    nv=q.BV(source.imm,width) if source.type==d.X86_OP_IMM else regval(ni.reg_name(source.reg),regs)
    if nv.size()<width:nv=z.ZeroExt(width-nv.size(),nv)
    original=replace(regs,dst,width,val);changed=replace(regs,dst,width,nv)
    s=z.Solver();s.add(z.Or(*[a!=b for a,b in zip(original,changed)]));result=s.check()
    return dict(result=str(result),counterexample=str(s.model()) if result==z.sat else None,
        old=raw.hex(),new=new.hex(),old_asm=old.mnemonic+' '+old.op_str,new_asm=ni.mnemonic+' '+ni.op_str,
        same_size=len(raw)==len(new),same_instruction_count=True,all_GPR_bits_compared=True,EFLAGS='Both instructions preserve all EFLAGS',
        memory_access='Neither old LEA nor replacement register/immediate MOV accesses data memory.',
        relocation_offsets=dict(old_disp=old.disp_offset,old_disp_size=old.disp_size,new_imm=ni.imm_offset,new_imm_size=ni.imm_size),
        query=s.to_smt2())
def templates():
    O.mkdir(exist_ok=True);(O/'proofs').mkdir(exist_ok=True);rows=[]
    families=[(32,'8d0578563412'),(32,'678d063412'),(32,'8d03'),(32,'668d03'),(32,'678d07'),
        (32,'8d0423'),(32,'8d4300'),(32,'66678d07'),(16,'8d07'),(16,'678d03'),(16,'668d07')]
    for mode,blob in families:
        raw=bytes.fromhex(blob);accepted=[]
        for new in alternatives(raw,mode):
            row=prove(raw,new,mode)
            if row['result']!='unsat':continue
            path=O/'proofs'/('mode%d-%s-%s.smt2'%(mode,blob,new.hex()));path.write_text(row.pop('query'))
            row.update(query=str(path),sha256=d.sha(path.read_bytes()),mode=mode);accepted.append(row)
        rows.append(dict(mode=mode,original=blob,alternatives=accepted,
            status='UNCONDITIONAL_SAME_SIZE' if accepted else 'NO_UNCONDITIONAL_SAME_SIZE_MOV_FOUND'))
    # Correlation/constant fixtures preserve the original predecessor unchanged.
    from prefix_semantic_catalog_v48 import semantics
    model=semantics();fixtures=[]
    for name,context,raw in [('zero-base','xor esi,esi','8d8678563412'),
        ('constant-base','mov esi,0x1000','8d8678563412'),
        ('correlation-constant','movzx ebx,bx;mov esi,65535;sub esi,ebx;mov edx,65535','8d0433'),
        ('partial16-modular','mov ebx,0xffff0001','668d4300')]:
        state,_,_=model(d.asm(context,0));regs=[state[r] for r in R32];old=bytes.fromhex(raw)
        value=z.simplify(lea_value(next(decoder(32).disasm(old,0)),regs));constant=value.as_long() if z.is_bv_value(value) else None
        accepted=[]
        for new in alternatives(old,32,constant):
            row=prove(old,new,32,regs,name)
            if row['result']=='unsat':row.pop('query');accepted.append(row)
        fixtures.append(dict(name=name,predecessor=context,original=raw,constant=str(value),same_size_proved=accepted,
            classification='SYNTHETIC_CONTEXT_NOT_A_REAL_SITE'))
    (O/'templates.json').write_text(json.dumps(dict(status='FORMAL_FAMILIES_NOT_SITE_APPROVAL',families=rows,contexts=fixtures,
        relocation_rule='For 8D /r disp32 -> C7 /0 imm32, both fields start at byte 2 and have width 4: an existing HIGHLOW relocation can stay at the same RVA if its exact identity is verified. Other layouts must revalidate relocation type, position and loader value; never drop a relocation.',
        bytes_recovered=0,production_approved=0),indent=2)+'\n')
    print('LEA MOV FAMILIES',len(rows),'accepted',sum(len(r['alternatives']) for r in rows),flush=True)
if __name__=='__main__':templates()
