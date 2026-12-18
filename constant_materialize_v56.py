"""Bounded SSA-constant materialization, independent of source patterns."""
import itertools,time
import constant_fold_v56 as f
z=f.z;d=f.d;s=f.s

def atoms(dst,value,known):
    result=[d.asm('mov '+dst+','+str(value),0)]
    if value==0:result.append(d.asm('xor '+dst+','+dst,0))
    for src,current in known.items():
        delta=(value-current)&0xffffffff;signed=delta if delta<0x80000000 else delta-0x100000000
        if -128<=signed<=127:
            result.append(d.asm('lea '+dst+',['+src+f'{signed:+d}'+']',0))
            if dst==src:
                if signed in [-1,1]:result.append(d.asm(('inc ' if signed==1 else 'dec ')+dst,0))
                if signed:result.extend(d.asm(op+' '+dst+','+str(signed if op=='add' else -signed),0) for op in ['add','sub'])
        if current==value:result.append(d.asm('mov '+dst+','+src,0))
        if dst==src:
            if (-current)&0xffffffff==value:result.append(d.asm('neg '+dst,0))
            if (~current)&0xffffffff==value:result.append(d.asm('not '+dst,0))
            for n in range(1,32):
                if current<<n&0xffffffff==value:result.append(d.asm('shl '+dst+','+str(n),0))
    # SIB alternatives are generated from known values, not hand-matched
    # instruction patterns. Keep only short natural displacements here.
    for base,index in itertools.product(known,repeat=2):
        if index=='esp':continue
        for scale in [1,2,4,8]:
            delta=(value-known[base]-known[index]*scale)&0xffffffff;delta=delta if delta<0x80000000 else delta-0x100000000
            if -128<=delta<=127:result.append(d.asm('lea '+dst+',['+base+'+'+index+'*'+str(scale)+f'{delta:+d}'+']',0))
    return sorted(set(result),key=lambda code:(len(code),code))[:12]

def synthesize(old,prestate=None,name='constant-materialization',max_nodes=12000):
    instructions=s.m.instructions(old)
    if not instructions or instructions[-1].mnemonic!='cmp':return dict(alternatives=[],reason='FINAL_DEFINED_FLAG_OBSERVER_REQUIRED')
    state=s.execute(old)
    if state['events'] or state['undefined']:return dict(alternatives=[],reason='MEMORY_OR_UNDEFINED_FLAG_PROOF_REQUIRED')
    facts=prestate or ((0,0),)*8;sub=[];condition=[];known={}
    for reg,(value,mask) in zip(s.R,facts):
        if mask:
            variable=z.BitVec(reg,32);condition.append((variable&mask)==value)
            sub.append((variable,(variable&z.BitVecVal((~mask)&0xffffffff,32))|z.BitVecVal(value,32)))
            if mask==0xffffffff:known[reg]=value
    pre=z.And(*condition) if condition else z.BoolVal(True);goals={}
    for reg in s.R:
        value=z.simplify(z.substitute(state['regs'][reg],*sub)) if sub else z.simplify(state['regs'][reg])
        initial=z.simplify(z.substitute(z.BitVec(reg,32),*sub)) if sub else z.BitVec(reg,32)
        if z.is_true(z.simplify(value==initial)):continue
        if not z.is_bv_value(value):return dict(alternatives=[],reason='NONCONSTANT_CHANGED_REGISTER_REQUIRES_GENERAL_DAG_SEARCH')
        goals[reg]=value.as_long()
    if not goals:return dict(alternatives=[],reason='NO_NEW_CONSTANT_REGISTER')
    targets=sorted(goals,key=s.R.index);front={0:[(b'',dict(known))]};nodes=0;begin=time.monotonic();complete=[]
    for depth in range(len(targets)+1):
        nxt={}
        for mask,programs in front.items():
            if mask==(1<<len(targets))-1:complete.extend(code for code,values in programs);continue
            for code,values in programs:
                for n,reg in enumerate(targets):
                    if mask>>n&1:continue
                    for atom in atoms(reg,goals[reg],values):
                        nodes+=1
                        if nodes>max_nodes or time.monotonic()-begin>12:break
                        blob=code+atom;new_values=dict(values);new_values[reg]=goals[reg];new_mask=mask|1<<n
                        nxt.setdefault(new_mask,[]).append((blob,new_values))
                    if nodes>max_nodes or time.monotonic()-begin>12:break
        front={mask:sorted({code:(code,values) for code,values in programs}.values(),key=lambda row:(len(row[0]),row[0]))[:24] for mask,programs in nxt.items()}
        if nodes>max_nodes or time.monotonic()-begin>12:break
    suffixes={bytes(instructions[-1].bytes)}
    # Full flag equivalence is checked for every choice; byte CMP is not
    # presumed to preserve PF/AF just because it preserves ZF.
    for reg in s.R:suffixes.add(d.asm('cmp '+reg+','+reg,0))
    programs=sorted({code+suffix for code in complete for suffix in suffixes},key=lambda code:(len(code),code))
    result=[];proofs=0
    for code in programs:
        if code==old:continue
        proofs+=1
        proof=f.prove(old,code,name+'-'+d.sha(old+code)[:20],pre)
        if proof.get('proved'):result.append(dict(new=code.hex(),bytes=len(code),proof=proof,construction='SSA_CONSTANT_MATERIALIZATION_DP',assembly=f.asm(code)))
        if proofs>=24 or len(result)>=8:break
    return dict(alternatives=result,SSA_constant_targets={r:hex(value) for r,value in goals.items()},
        node_budget=max_nodes,nodes=nodes,proof_budget=24,proofs=proofs,materialization_order_search=True,
        known_bits_precondition=pre.sexpr(),production_approved=False)

def main():
    import json
    original=bytes.fromhex('b981000000b800a01704f7e183fa02')
    result=synthesize(original,name='automatic-user-fold')
    assert result['alternatives'] and min(a['bytes'] for a in result['alternatives'])==15
    f.s.v.dump(f.O/'automatic-constant-synthesis.json',dict(status='PASS',original=original.hex(),result=result,
        hardware_probe_is_still_rejected=True,manual_source_patterns_required=False,ISO_changes=0))
    print('AUTOMATIC SSA CONSTANT SYNTHESIS',len(result['alternatives']),'alternatives; minimum15 bytes',flush=True)

if __name__=='__main__':main()
