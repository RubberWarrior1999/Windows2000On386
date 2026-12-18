"""Coefficient DP, signed addition/subtraction chains and typed wide lowering.

Source patterns are not matched. An affine hypothesis reconstructed from SSA
must be UNSAT-verified before its coefficient is used to generate programs.
"""
import json,math,time
import superopt_ssa_v55 as s
z=s.z;d=s.d;O=s.O
FIXTURES=[
 ('IMUL45','imul eax,ebx,45;cmp edx,ecx'),
 ('IMUL135','imul eax,ebx,135;cmp edx,ecx'),
 ('IMUL-negative15','imul eax,ebx,-15;cmp edx,ecx'),
 ('three-LEA','lea eax,[ebx+4];lea eax,[eax+8];lea eax,[eax+16];cmp edx,ecx'),
 ('chain16','mov eax,ebx;add eax,4;sub eax,2;inc eax;dec eax;add eax,8;sub eax,8;not eax;not eax;xor eax,0;or eax,0;add eax,1;sub eax,1;neg eax;neg eax;cmp edx,ecx'),
 ('whole-block22','mov eax,ebx;'+'add eax,3;sub eax,2;'*10+'cmp edx,ecx'),
 ('wide-SHR','shrd eax,edx,5;shr edx,5;cmp ecx,ebx'),
 ('dead-SHLD0','shld eax,edx,0;mov ebx,ebx;cmp ecx,esi')]

def data_equal(a,b):
    s.poll_budget('hypothesis')
    solver=z.Solver();solver.set(timeout=750);solver.add(a!=b);result=solver.check()
    s.record_counterexample(solver,result,'SSA_AFFINE_RECONSTRUCTION_HYPOTHESIS')
    return result==z.unsat

def coefficient_programs(dst,source,width,coefficient,offset,initial=b'',max_nodes=8000):
    names=s.R if width==32 else s.prior.lm.R16;dn=names[s.R.index(dst)];sn=names[s.R.index(source)]
    alias=dst==source
    start=initial if initial else b'' if alias else d.asm('mov '+dn+','+sn,0)
    front=[(1,start,2 if start else 0)]
    if not initial and source!='esp':
        for factor in [2,3,5,9]:
            for code in s.prior.enc_lea(s.R.index(dst),s.R.index(source),s.R.index(source),factor-1,0,width):
                if len(code)<=4:front.append((factor,code,2))
    seen={}
    for value,program,cost in front:seen.setdefault(value,[]).append((cost,len(program)))
    found=[];nodes=0;begin=time.monotonic();bound=min(4096,max(256,abs(coefficient)*2))
    for depth in range(7):
        nxt=[]
        for value,program,cost in front:
            if value==coefficient:
                for final in ([b''] if offset==0 else [d.asm('add '+dn+','+str(offset),0)]+s.prior.enc_lea(s.R.index(dst),s.R.index(dst),None,1,offset&0xffffffff,width)):
                    found.append((program+final,cost+(2 if final else 0)))
            actions=[]
            for factor in [2,3,5,9]:
                scale=factor-1
                if scale in [1,2,4,8]:actions.extend((value*factor,code,2) for code in s.prior.enc_lea(s.R.index(dst),s.R.index(dst),s.R.index(dst),scale,0,width) if len(code)<=4)
            actions += [(value*2,d.asm('add '+dn+','+dn,0),2),(-value,d.asm('neg '+dn,0),2)]
            for count in [1,2,3,4]:actions.append((value*(1<<count),d.asm('shl '+dn+','+str(count),0),3))
            if not alias:
                actions += [(value+1,d.asm('add '+dn+','+sn,0),2),(value-1,d.asm('sub '+dn+','+sn,0),2)]
            for number,code,cycles in actions:
                nodes+=1
                s.poll_budget('node')
                if nodes>max_nodes or time.monotonic()-begin>10:break
                if abs(number)>bound:continue
                new=program+code;pair=(cost+cycles,len(new));previous=seen.get(number,[])
                if any(c<=pair[0] and b<=pair[1] for c,b in previous):continue
                seen[number]=[p for p in previous if not(pair[0]<=p[0] and pair[1]<=p[1])]+[pair]
                nxt.append((number,new,pair[0]))
            if nodes>max_nodes or time.monotonic()-begin>10:break
        front=sorted(nxt,key=lambda x:(abs(coefficient-x[0]),x[2],len(x[1])))[:64]
        if not front or nodes>max_nodes or time.monotonic()-begin>10:break
    return list(dict.fromkeys(code for code,cost in sorted(found,key=lambda x:(x[1],len(x[0])))))[:12],nodes

def optimize(old):
    ins=s.m.instructions(old);goal=s.execute(old)
    if goal['events'] or ins[-1].mnemonic!='cmp':return dict(alternatives=[],reason='Memory or final flag liveness not proved')
    suffix=bytes(ins[-1].bytes);prefix=b''
    for i in ins[:-1]:
        if i.mnemonic=='mov' and i.operands[0].type==d.X86_OP_REG and i.operands[1].type==d.X86_OP_IMM:prefix+=bytes(i.bytes)
        else:break
    initial=s.execute(prefix);changed=[r for r in s.R if not z.is_true(z.simplify(goal['regs'][r]==initial['regs'][r]))]
    alternatives=[];hypotheses=[];nodes=0
    def accept(code,construction):
        new=prefix+code+suffix
        if new==old:return
        proof=s.verify(old,new,save=O/'proofs'/('dp-'+d.sha(old+new)[:24]+'.smt2'))
        if proof['proved']:alternatives.append(dict(new=new.hex(),asm=[i.mnemonic+' '+i.op_str for i in s.m.instructions(new)],
            bytes=len(new),instructions=len(s.m.instructions(new)),theoretical_bytes_saved=len(old)-len(new),proof=proof,construction=construction))
    if not changed:accept(b'','SSA_DEAD_INTERMEDIATE_ELIMINATION')
    if changed==['eax','edx'] or set(changed)=={'eax','edx'}:
        for width in [32,16]:
            target=z.Concat(goal['regs']['edx'],goal['regs']['eax']) if width==32 else z.Concat(z.Extract(15,0,goal['regs']['edx']),z.Extract(15,0,goal['regs']['eax']))
            lo,hi=('eax','edx') if width==32 else ('ax','dx');value=initial['regs']['eax'] if width==32 else z.Extract(15,0,initial['regs']['eax'])
            for signed in [False,True]:
                extended=(z.SignExt if signed else z.ZeroExt)(width,value)
                c=s.prior.number(target,[1 if r=='eax' else 0 for r in s.R]);mask=(1<<(width*2))-1
                if not data_equal(target,extended*s.prior.lm.q.BV(c,width*2)):continue
                hypotheses.append(dict(width=width,result_bits=width*2,signed=signed,coefficient=c,affine_relation_proved=True))
                if c<=0 or c&(c-1) or c>1<<(width-1):continue
                n=c.bit_length()-1
                if not n:continue
                if not signed:
                    for last in ['shl '+lo+','+str(n)]+(['add '+lo+','+lo] if n==1 else []):
                        accept(d.asm('mov '+hi+','+lo+';shr '+hi+','+str(width-n)+';'+last,0),'SSA_WIDE_SHIFT_MOVE_HIGH_FIRST')
                        accept(d.asm('xor '+hi+','+hi+';shld '+hi+','+lo+','+str(n)+';'+last,0),'SSA_WIDE_SHLD_ZERO_EXTEND')
                else:accept(d.asm('mov '+hi+','+lo+';sar '+hi+','+str(width-1)+';shld '+hi+','+lo+','+str(n)+';shl '+lo+','+str(n),0),'SSA_WIDE_SHLD_SIGN_EXTEND')
    if len(changed)==1:
        dst=changed[0]
        for width in [32,16]:
            target=goal['regs'][dst] if width==32 else z.Extract(15,0,goal['regs'][dst])
            if width==16 and not data_equal(z.Extract(31,16,goal['regs'][dst]),z.Extract(31,16,initial['regs'][dst])):continue
            zero=s.prior.number(target,[0]*8);mask=(1<<width)-1;offset=zero if zero<1<<(width-1) else zero-(1<<width)
            for src in s.R:
                one=[1 if r==src else 0 for r in s.R];coefficient=(s.prior.number(target,one)-zero)&mask
                if coefficient>=1<<(width-1):coefficient-=1<<width
                if not coefficient or abs(coefficient)>4096:continue
                value=initial['regs'][src] if width==32 else z.Extract(15,0,initial['regs'][src])
                if not data_equal(target,value*s.prior.lm.q.BV(coefficient,width)+s.prior.lm.q.BV(offset,width)):continue
                hypotheses.append(dict(width=width,source=src,coefficient=coefficient,offset=offset,affine_relation_proved=True))
                programs,used=coefficient_programs(dst,src,width,coefficient,offset);nodes+=used
                for program in programs:accept(program,'COEFFICIENT_PARETO_DYNAMIC_PROGRAMMING')
            # Typed primitive inputs permit zero/sign extensions before the
            # same coefficient DP (e.g. full16-bit AL*constant results).
            for src in ['eax','ebx','ecx','edx']:
                for source_width in [8,16]:
                    if source_width>=width:continue
                    low=z.Extract(source_width-1,0,initial['regs'][src]);one=[1 if r==src else 0 for r in s.R]
                    coefficient=(s.prior.number(target,one)-zero)&mask
                    if coefficient>=1<<(width-1):coefficient-=1<<width
                    if not coefficient or abs(coefficient)>4096:continue
                    for signed in [False,True]:
                        value=(z.SignExt if signed else z.ZeroExt)(width-source_width,low)
                        if not data_equal(target,value*s.prior.lm.q.BV(coefficient,width)+s.prior.lm.q.BV(offset,width)):continue
                        dest_name=(s.R if width==32 else s.prior.lm.R16)[s.R.index(dst)]
                        source_name={'eax':'al','ebx':'bl','ecx':'cl','edx':'dl'}[src] if source_width==8 else s.prior.lm.R16[s.R.index(src)]
                        primitive=d.asm(('movsx' if signed else 'movzx')+' '+dest_name+','+source_name,0)
                        hypotheses.append(dict(width=width,source=src,primitive_width=source_width,signed=signed,coefficient=coefficient,offset=offset,affine_relation_proved=True))
                        programs,used=coefficient_programs(dst,dst,width,coefficient,offset,initial=primitive);nodes+=used
                        for program in programs:accept(program,'TYPED_EXTENSION_AND_COEFFICIENT_DP')
    return dict(original=old.hex(),SSA=s.ssa(old),alternatives=list({a['new']:a for a in alternatives}.values()),
        reconstructed_affine_relations=hypotheses,DP_nodes=nodes,DP_node_budget=8000,
        caveat='Heuristic cycle estimates rank DP only; whole-sequence PIT selects definitive profiles. No liveness of unproved registers/flags is assumed.')

def main():
    O.mkdir(exist_ok=True);(O/'proofs').mkdir(exist_ok=True);rows=[]
    windows=[(w['name'],bytes.fromhex(w['original'])) for w in json.loads((O/'catalog.json').read_text())['windows']]
    windows += [(name,d.asm(code,0)) for name,code in FIXTURES]
    for name,old in windows:
        row=optimize(old);row.update(name=name,classification='SYNTHETIC_TYPED_DP_REGRESSION_NOT_REAL_SITE');rows.append(row)
        s.v.dump(O/'DP-progress.json',dict(completed=len(rows),total=len(windows),windows=rows))
        print('SSA DP',name,len(row['alternatives']),row.get('DP_nodes'),flush=True)
    s.v.dump(O/'DP-catalog.json',dict(status='COMPLETE_BUDGETED_COEFFICIENT_AND_WIDE_SEARCH',windows=rows,
        search='Coefficient DP with addition/subtraction, signed coefficients, SIB multipliers2/3/5/9 and binary shifts; typed wide shift DAGs lower to data-dependent register schedules. Every affine hypothesis and every emitted program is SMT verified.',
        production_approved=0,actual_bytes_recovered=0,ISO_changes=0))
if __name__=='__main__':main()
