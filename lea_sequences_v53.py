"""Bounded semantic synthesis for whole LEA/register sequences.

Enumeration is over instruction/EA expressions, not source instruction patterns.
Endpoint equivalence, boundary equivalence and runtime exception evidence are
separate gates. A counterexample is saved as a reproducible regression artifact.
"""
import functools,inspect,itertools,json,random,struct,sys
import validate_boolean_candidates_v45 as v
from validate_movzx_boundary_v46 import NT4
sys.path.insert(0,str(NT4))
import prefix_model_v26 as m
import lea_mov_v52 as lm
z=m.z;O=v.R/'reports/lea-sequences-v53';R=lm.R32

def configure_model():
    src=inspect.getsource(m.execute).replace('@functools.lru_cache(maxsize=4096)','')
    src=src.replace("if op not in ['mov'","if op not in ['imul','mov'")
    needle="        elif op=='mov':write(0,read(1))"
    replacement="""        elif op=='imul':
            if len(a) not in [2,3] or any(o.type==xc.X86_OP_MEM for o in a):raise ValueError('unsupported IMUL form')
            width=a[0].size*8
            x=read(0) if len(a)==2 else read(1)
            y=read(1) if len(a)==2 else read(2)
            if y.size()!=width:y=z.Extract(width-1,0,y) if y.size()>width else z.SignExt(width-y.size(),y)
            product=z.SignExt(width,x)*z.SignExt(width,y);low=z.Extract(width-1,0,product)
            write(0,low);overflow=product!=z.SignExt(width,low);put('CF',overflow);put('OF',overflow)
            for flag in ['SF','ZF','AF','PF']:uf(flag,j)
        elif op=='mov':write(0,read(1))"""
    assert needle in src;src=src.replace(needle,replacement);ns=dict(m.__dict__)
    exec(compile(src,'v53-IMUL-extended-model','exec'),ns)
    return functools.lru_cache(maxsize=16000)(ns['execute'])
execute=configure_model()

def compare(old,new,save=None,mode=32):
    a,b=execute(old,mode),execute(new,mode)
    if a['events'] or b['events']:raise ValueError('Memory/stack sequence needs a separate transaction and fault model')
    def obligation(x,y):
        return z.Or(*([x[1][r]!=y[1][r] for r in m.GPRS]+[x[2][f]!=y[2][f] for f in m.FLAGS if f not in x[3] and f not in y[3]]))
    x,y=a['states'][-1],b['states'][-1];s=z.Solver();s.set(timeout=1500)
    endpoint_contract=x[3]==y[3]
    s.add(obligation(x,y));result=s.check()
    row=dict(endpoint_proved=result==z.unsat and endpoint_contract,endpoint_query_result=str(result),
        endpoint_scope='All GPR bits and defined EFLAGS plus undefined contract; continuation EIP and instruction-fetch behavior are separate layout gates.',
        next_EIP_equal=len(old)==len(new),
        undefined_contract_equal=endpoint_contract,old_undefined=sorted(x[3]),new_undefined=sorted(y[3]),
        counterexample={str(k):str(s.model()[k]) for k in s.model().decls()} if result==z.sat else None,
        same_boundaries=[x[0] for x in a['states']]==[y[0] for y in b['states']],strict_proved=False,
        all_GPR_bits=True,defined_EFLAGS_compared=True,data_memory_accesses=0)
    oldi=m.instructions(old,mode);newi=m.instructions(new,mode)
    if row['same_boundaries']:
        diffs=[];undefined_provenance=True
        for oi,ni,x,y in zip(oldi,newi,a['states'],b['states']):
            if x[3]!=y[3]:undefined_provenance=False
            # Newly undefined arithmetic flags cannot be equated solely by
            # giving different instructions the same nondeterministic symbol.
            if bytes(oi.bytes)!=bytes(ni.bytes) and (oi.mnemonic in ['imul','and','or','xor','test','shl','sal','shr','sar','rol','ror'] or ni.mnemonic in ['imul','and','or','xor','test','shl','sal','shr','sar','rol','ror']):undefined_provenance=False
            diffs.append(obligation(x,y))
        bs=z.Solver();bs.set(timeout=1500);bs.add(z.Or(*diffs));r=bs.check()
        row.update(strict_proved=r==z.unsat and undefined_provenance,all_boundaries_query_result=str(r),
            undefined_provenance_retained=undefined_provenance)
    if save:
        save.parent.mkdir(exist_ok=True);save.write_text(s.to_smt2());row['query']=str(save);row['query_sha256']=v.d.sha(save.read_bytes())
    row['strict_rejection']=None if row['strict_proved'] else 'Changed instruction boundaries/count, intermediate state, flag contract/provenance, or unresolved SMT result'
    return row

def enc_lea(dst,base,index,scale,disp,width=32):
    prefix=b'\x66' if width==16 else b'';out=[];signed=disp if disp<0x80000000 else disp-0x100000000
    if base is None and index is None:return [prefix+b'\x8d'+bytes([dst<<3|5])+struct.pack('<I',disp&0xffffffff)]
    sib_needed=index is not None or base==4 or base is None
    for force_sib in ([True] if sib_needed else [False,True]):
        for mod,size in [(0,0),(1,1),(2,4)]:
            if base is None:
                if mod!=0:continue
                size=4
            elif mod==0 and (disp or base==5):continue
            if size==1 and not -128<=signed<=127:continue
            tail=b'' if size==0 else bytes([disp&255]) if size==1 else struct.pack('<I',disp&0xffffffff)
            rm=4 if force_sib else base;body=prefix+b'\x8d'+bytes([mod<<6|dst<<3|rm])
            if force_sib:body+=bytes([{1:0,2:1,4:2,8:3}[scale]<<6|((index if index is not None else 4)<<3)|(base if base is not None else 5)])
            out.append(body+tail)
    return list(dict.fromkeys(out))

def number(expr,values):
    return z.simplify(z.substitute(expr,*[(z.BitVec(r,32),lm.q.BV(n,32)) for r,n in zip(R,values)])).as_long()

def grammar(target,state,dst,width=32,mode=32):
    """Semantic signatures filter a ModR/M/SIB/MOV/arithmetic expression grammar."""
    rng=random.Random(5301);samples=[[0]*8,[0xffffffff]*8]+[[rng.getrandbits(32) for _ in R] for n in range(6)]
    mask=(1<<width)-1;want=[number(target,s)&mask for s in samples]
    vals=[[number(state[r],s)&mask for s in samples] for r in R]
    prefix=b'\x66' if width==16 else b'';pool=set()
    for base in [None]+list(range(8)):
        for index in [None]+[j for j in range(8) if j!=4]:
            for scale in ([1] if index is None else [1,2,4,8]):
                def partial(n):return (vals[base][n] if base is not None else 0)+(vals[index][n]*scale if index is not None else 0)
                disp=(want[0]-partial(0))&mask
                if all((partial(n)+disp)&mask==want[n] for n in range(len(samples))):
                    # A sign-extended small disp is a natural shorter encoding.
                    signed=disp if disp<1<<(width-1) else disp-(1<<width)
                    pool.update(enc_lea(dst,base,index,scale,signed&0xffffffff,width))
    for src in range(8):
        if vals[src]==want:
            pool.add(prefix+b'\x89'+bytes([0xc0|src<<3|dst]));pool.add(prefix+b'\x8b'+bytes([0xc0|dst<<3|src]))
        if width==32:
            val16=[n&65535 for n in vals[src]]
            if val16==want:pool.add(b'\x0f\xb7'+bytes([0xc0|dst<<3|src]))
        # Signed multiply constants are grammar terminals, not sequence patterns.
        for coefficient in range(-16,17):
            if coefficient in [0,1]:continue
            if all((n*coefficient)&mask==w for n,w in zip(vals[src],want)):
                pool.add(prefix+b'\x6b'+bytes([0xc0|dst<<3|src,coefficient&255]))
    if len(set(want))==1:
        imm=want[0].to_bytes(width//8,'little');pool.add(prefix+bytes([0xb8+dst])+imm);pool.add(prefix+b'\xc7'+bytes([0xc0|dst])+imm)
    # Unary and binary grammar terminals use the existing destination state.
    for op in ['neg','not','inc','dec']:
        code=v.d.asm(op+' '+(R if width==32 else lm.R16)[dst],0)
        try:
            out=execute(code);expr=out['regs'][R[dst]];expr=z.substitute(expr,*[(z.BitVec(r,32),state[r]) for r in R])
            if all(number(expr,s)&mask==w for s,w in zip(samples,want)):pool.add(code)
        except ValueError:pass
    if mode==16:
        converted=set()
        for code in pool:
            i=m.instructions(code,32)[0];body=code[1:] if code[0]==0x66 else b'\x66'+code
            converted.add((b'\x67' if i.mnemonic=='lea' else b'')+body)
        pool=converted
        # Native16 EAs are a second expression grammar, not an emulation of
        # 32-bit SIB. Zero extension is checked when the destination is32.
        matrix={0:(3,6),1:(3,7),2:(5,6),3:(5,7),4:(6,),5:(7,),6:(5,),7:(3,)}
        for rm,ids in matrix.items():
            displacement=(want[0]-sum(vals[j][0] for j in ids))&65535
            if not all(((sum(vals[j][n] for j in ids)+displacement)&65535)==want[n] for n in range(len(samples))):continue
            signed=displacement if displacement<32768 else displacement-65536
            for mod,size in [(0,0),(1,1),(2,2)]:
                if mod==0 and (displacement or rm==6):continue
                if size==1 and not -128<=signed<=127:continue
                tail=b'' if not size else bytes([displacement&255]) if size==1 else struct.pack('<H',displacement)
                pool.add((b'\x66' if width==32 else b'')+b'\x8d'+bytes([mod<<6|dst<<3|rm])+tail)
    return sorted(pool,key=lambda b:(len(b),b))

def synthesize(old,limit=24,mode=32):
    original=execute(old,mode);ins=m.instructions(old,mode);initial={r:z.BitVec(r,32) for r in R};results=[]
    # Discover one-instruction bodies, optionally retaining original final flag
    # normalizers/instructions. Full registers reject guessed dead temporaries.
    for suffix_count in range(min(2,len(ins)-1)+1):
        body_ins=ins[:-suffix_count] if suffix_count else ins
        suffix=b''.join(bytes(i.bytes) for i in ins[-suffix_count:]) if suffix_count else b''
        body=b''.join(bytes(i.bytes) for i in body_ins);out=execute(body,mode)
        changed=[r for r in R if not z.is_true(z.simplify(out['regs'][r]==initial[r]))]
        if len(changed)!=1:continue
        dst=R.index(changed[0]);full=out['regs'][changed[0]]
        for width in [32,16]:
            if width==16 and not z.is_true(z.simplify(z.Extract(31,16,full)==z.Extract(31,16,initial[changed[0]]))):continue
            target=full if width==32 else z.Extract(15,0,full)
            for code in grammar(target,initial,dst,width,mode):
                new=code+suffix
                if new==old:continue
                proof=compare(old,new,mode=mode)
                if proof['endpoint_proved']:
                    results.append(dict(new=new.hex(),asm=[i.mnemonic+' '+i.op_str for i in m.instructions(new,mode)],
                        theoretical_bytes_saved=len(old)-len(new),**proof))
                    if len(results)>=limit:break
            if len(results)>=limit:break
        if len(results)>=limit:break
    # Preserve each boundary using the symbolic state produced by the complete
    # unchanged prefix. Cross-instruction correlations are discovered here.
    prefix=b''
    for i in ins:
        if i.mnemonic=='lea':
            state=execute(prefix,mode)['regs'] if prefix else initial
            target_state=execute(prefix+bytes(i.bytes),mode);dst=R.index(m.FAMILIES[i.reg_name(i.operands[0].reg)][0]);width=i.operands[0].size*8
            target=target_state['regs'][R[dst]];target=target if width==32 else z.Extract(15,0,target)
            for code in grammar(target,state,dst,width,mode):
                if len(code)!=i.size or code==bytes(i.bytes):continue
                new=prefix+code+old[len(prefix)+i.size:];proof=compare(old,new,mode=mode)
                if proof['strict_proved']:results.append(dict(new=new.hex(),asm=[j.mnemonic+' '+j.op_str for j in m.instructions(new,mode)],
                    theoretical_bytes_saved=0,**proof))
        prefix+=bytes(i.bytes)
    return list({r['new']:r for r in results}.values())

FIXTURES=[
 ('LEA+LEA','lea eax,[ebx+4];lea eax,[eax+8]'),
 ('LEA+ADD','lea eax,[ebx+4];add eax,8;cmp edx,ecx'),
 ('LEA+SUB','lea eax,[ebx+4];sub eax,8;cmp edx,ecx'),
 ('LEA+INC','lea eax,[ebx+4];inc eax;cmp edx,ecx'),
 ('LEA+DEC','lea eax,[ebx+4];dec eax;cmp edx,ecx'),
 ('LEA+SHL','lea eax,[ebx+ebx];shl eax,1;cmp edx,ecx'),
 ('LEA+IMUL','lea eax,[ebx+ebx*2];imul eax,eax,3;cmp edx,ecx'),
 ('LEA+NEG','lea eax,[ebx];neg eax;cmp edx,ecx'),
 ('LEA+AND','lea eax,[ebx];and eax,65535;cmp edx,ecx'),
 ('LEA+OR','lea eax,[ebx];or eax,0;cmp edx,ecx'),
 ('LEA+XOR','lea eax,[ebx];xor eax,0;cmp edx,ecx'),
 ('LEA+MOV-dead-intermediate','lea eax,[ebx+esi];mov eax,edx'),
 ('MOV+LEA','mov eax,ebx;lea eax,[eax+esi]'),
 ('ADD+LEA','add eax,4;lea eax,[eax+8];cmp edx,ecx'),
 ('SUB+LEA','sub eax,4;lea eax,[eax+8];cmp edx,ecx'),
 ('IMUL+LEA','imul eax,ebx,3;lea eax,[eax+ebx*2];cmp edx,ecx'),
 ('SHL+LEA','shl eax,1;lea eax,[eax+eax*2];cmp edx,ecx'),
 ('partial16-modular','lea ax,[ebx+esi];add ax,7;cmp edx,ecx'),
 ('zero-known-strict','xor edx,edx;lea eax,[ebx+edx]'),
 ('reuse-prior-result','lea edx,[ebx+esi];lea eax,[ebx+esi]'),
 ('LEA+AND+OR-three','lea ax,[ebx+esi];and ax,65535;or ax,0;cmp edx,ecx')]

def main():
    O.mkdir(exist_ok=True);(O/'proofs').mkdir(exist_ok=True);rows=[]
    for n,(name,code) in enumerate(FIXTURES):
        old=v.d.asm(code,0);alts=synthesize(old);row=dict(family=name,old=old.hex(),assembly=code,alternatives=alts,
            classification='SYNTHETIC_GENERATOR_REGRESSION_NOT_REAL_SITE')
        for k,a in enumerate(alts):a.update(compare(old,bytes.fromhex(a['new']),O/'proofs'/('%02d-%03d.smt2'%(n,k))))
        rows.append(row);print('SYNTH',name,len(alts),sum(a['strict_proved'] for a in alts),flush=True)
        v.dump(O/'synthesis-progress.json',dict(completed=n+1,total=len(FIXTURES),families=rows))
    # Permanent regressions: arithmetic value equality alone loses flags, upper
    # halves, auxiliary registers, or intermediate debugger states.
    regressions=[]
    for name,old,new in [('flags','lea eax,[ebx];add eax,1','lea eax,[ebx+1]'),
      ('auxiliary','lea edx,[ebx+esi];mov eax,edx','lea eax,[ebx+esi]'),
      ('partial-upper','lea ax,[ebx+esi]','lea eax,[ebx+esi]'),
      ('lost-boundary','lea eax,[ebx+4];lea eax,[eax+8]','lea eax,[ebx+12]'),
      ('xor-is-not-mov-flags','lea eax,[ebx];xor eax,eax','mov eax,0')]:
        a=v.d.asm(old,0);b=v.d.asm(new,0);proof=compare(a,b,O/'proofs'/('reject-'+name+'.smt2'))
        assert not proof['strict_proved'];regressions.append(dict(name=name,old=a.hex(),new=b.hex(),**proof))
    v.dump(O/'synthesis.json',dict(status='COMPLETE_BOUNDED_SEMANTIC_SYNTHESIS',families=rows,regressions=regressions,
        grammar='ModR/M and SIB scales1/2/4/8, natural disp0/8/32, MOV reg/imm and MOVZX, signed IMUL factors -16..16, unary arithmetic; one-instruction bodies plus up to2 unchanged suffix instructions, and exact-size replacements at every original LEA boundary.',
        all_values_proved='8 sample signatures only filter candidates; admission always requires Z3 UNSAT across all source values and 256 GPR bits.',
        limitations='Finite grammar and register-only blocks. No guessed dead-register/flag liveness, no unmodeled memory or stack removal. Changed undefined-flag producers cannot receive strict approval.',
        production_approved=0,actual_bytes_recovered=0,ISO_changes=0))
if __name__=='__main__':main()
