"""Symbolic DAG + exhaustive real-byte CPL3 execution of compacted helpers."""
import collections,json,sys
from pathlib import Path
import constant_fold_v56 as f
from test_maxperf_component_v54 import Machine
O=f.O/'compact';s=f.s;z=f.z

def decode_function(p):
    instructions={};todo=[0x40dc]
    while todo:
        at=todo.pop()
        if at in instructions:continue
        i=next(f.d.MD.disasm(p.get_data(at,15),at));instructions[at]=i
        if i.mnemonic=='ret':continue
        if i.mnemonic.startswith('j'):
            assert i.mnemonic in ['je','jne','jmp'];todo.append(int(i.op_str,16))
            if i.mnemonic=='jmp':continue
        todo.append(at+i.size)
    return instructions

def apply(raw,state,pc,label):
    step=s.execute(raw);subs=[(z.BitVec(r,32),state['regs'][r]) for r in s.R]+[(z.Bool(flag),state['flags'][flag]) for flag in s.m.FLAGS]
    for event in step['events']:
        assert event['kind']=='read'
        value=event['value'];subs.append((value,z.BitVec('CONTROL_WORD',16) if value.size()==16 else z.BitVec('CALLER_STACK_WORD',32)))
    result={}
    for kind in ['regs','flags']:
        result[kind]={}
        for key,value in step[kind].items():
            ufs=[(z.Bool(name),z.Bool(label+'_'+hex(pc)+'_'+name)) for name in s.variables(value) if name.startswith('UF_')]
            value=z.substitute(value,*ufs) if ufs else value
            result[kind][key]=z.simplify(z.substitute(value,*subs))
    return result

def symbolic(p,label):
    instructions=decode_function(p);successors={};degree=collections.Counter();edges=collections.defaultdict(list)
    for pc,i in instructions.items():
        if i.mnemonic=='ret':out=[]
        elif i.mnemonic=='jmp':out=[int(i.op_str,16)]
        elif i.mnemonic in ['je','jne']:out=[int(i.op_str,16),pc+i.size]
        else:out=[pc+i.size]
        successors[pc]=out
        for dest in out:degree[dest]+=1
    state=dict(regs={r:z.BitVec('INPUT_'+r,32) for r in s.R},flags={flag:z.Bool('INPUT_'+flag) for flag in s.m.FLAGS})
    edges[0x40dc].append((z.BoolVal(True),state));todo=collections.deque([0x40dc]);visited=set();returns=[]
    while todo:
        pc=todo.popleft();i=instructions[pc];inputs=edges[pc];visited.add(pc)
        assert inputs
        reach=z.simplify(z.Or(*[condition for condition,state in inputs]));merged={}
        for kind,keys in [('regs',s.R),('flags',s.m.FLAGS)]:
            merged[kind]={}
            for key in keys:
                value=inputs[-1][1][kind][key]
                for condition,incoming in reversed(inputs[:-1]):value=z.If(condition,incoming[kind][key],value)
                merged[kind][key]=z.simplify(value)
        if i.mnemonic=='ret':
            merged['regs']['esp']=merged['regs']['esp']+4;returns.append((reach,merged));continue
        if i.mnemonic in ['je','jne','jmp']:outstate=merged
        else:outstate=apply(bytes(i.bytes),merged,pc,label)
        for n,dest in enumerate(successors[pc]):
            predicate=reach
            if i.mnemonic in ['je','jne']:
                taken=merged['flags']['ZF'] if i.mnemonic=='je' else z.Not(merged['flags']['ZF'])
                predicate=z.And(reach,taken if n==0 else z.Not(taken))
            edges[dest].append((z.simplify(predicate),outstate));degree[dest]-=1
            if degree[dest]==0:todo.append(dest)
    assert len(visited)==len(instructions) and len(returns)==1,'Loop, unclosed path or unexpected return'
    return returns[0],len(visited)

def symbolic_main():
    reports=[]
    for name in ['byte-compares','inline-tails']:
        row=json.loads((O/name/'component.json').read_text());p=f.d.pefile.PE(row['source']);q=f.d.pefile.PE(row['path'])
        (ar,a),oldnodes=symbolic(p,'original');(br,b),newnodes=symbolic(q,name)
        differences=[z.Not(ar),z.Not(br)]+[a['regs'][r]!=b['regs'][r] for r in s.R]+[a['flags'][flag]!=b['flags'][flag] for flag in s.m.FLAGS if flag!='AF']
        # The real caller's unchanged MOV then ADD defines AF before any use.
        raw=p.get_data(0x4199,7);assert raw.hex()=='8b4c241483c404'
        ac,bc=apply(raw,a,0x4199,'original-caller'),apply(raw,b,0x4199,'new-caller')
        differences += [ac['regs'][r]!=bc['regs'][r] for r in s.R]+[ac['flags'][flag]!=bc['flags'][flag] for flag in s.m.FLAGS]
        solver=z.Solver();solver.set(timeout=15000);solver.add(z.Or(*[z.simplify(x,som=True) for x in differences]));result=solver.check()
        data=solver.to_smt2().encode();path=O/name/('function-proof-'+f.d.sha(data)+'.smt2');path.write_bytes(data)
        assert result==z.unsat,(name,str(result))
        proof=dict(status='PASS',solver_result=str(result),query=str(path),sha256=f.d.sha(data),
            helper_all_256_GPR_bits=True,helper_five_defined_arithmetic_flags=True,helper_AF_undefined_not_equated=True,
            actual_caller_all_six_arithmetic_flags_and_GPRs=True,all_paths_reach_RETURN=True,
            argument='Unrestricted16-bit memory input, initial high register bits unrestricted',old_DAG_nodes=oldnodes,new_DAG_nodes=newnodes,
            memory='One unchanged16-bit argument read, original32-bit RET stack read, and unchanged caller32-bit stack read; no new data access',
            instruction_fetch_and_fault_restart_tested_separately=True,production_promoted=False)
        f.s.v.dump(O/name/'symbolic-tests.json',proof);reports.append(proof)
        print('V56 FUNCTION SYMBOLIC PASS',name,flush=True)
    return reports

def exhaustive():
    rows=[json.loads((O/name/'component.json').read_text()) for name in ['byte-compares','inline-tails']]
    old=Path(rows[0]['source']).read_bytes();previous=json.loads((f.R/'reports/maxperf-v54/component.json').read_text())
    raws=[old,old,Path(previous['path']).read_bytes()]+[Path(row['path']).read_bytes() for row in rows]
    comparisons=0
    for base in [rows[0]['original_base'],0x50000000]:
        machines=[Machine(raw,base,strict=(n==1)) for n,raw in enumerate(raws)]
        for word in range(65536):
            values=[machine.run(word,word) for machine in machines]
            assert all(value==values[0] for value in values[1:]),(hex(base),hex(word),values)
            comparisons+=1
        print('V56 FIVE-VARIANT ABI PASS',hex(base),65536,flush=True)
    report=dict(status='PASS',control_words=65536,bases=2,input_contexts=comparisons,variants=5,
        actual_emulations=comparisons*5,all_full_GPRs_raw_EFLAGS_stack_and_memory_reads_equal=True,CPL=3,
        source='original, strict-v47 form, compact-v54, byte-compare-v56, inline-tail-v56',
        no_new_data_access_or_shared_write=True,fault_tests='Separate86Box ROM handlers, not Unicorn permission repair',production_promoted=False)
    f.s.v.dump(O/'component-tests.json',report)

if __name__=='__main__':
    if '--symbolic' in sys.argv:symbolic_main()
    else:exhaustive()
