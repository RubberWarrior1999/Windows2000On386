def symbolic_pages(p,label):
    instructions=decode_function(p);successors={};degree=collections.Counter();edges=collections.defaultdict(list)
    for pc,i in instructions.items():
        if i.mnemonic=='ret':out=[]
        elif i.mnemonic=='jmp':out=[int(i.op_str,16)]
        elif i.mnemonic in ['je','jne']:out=[int(i.op_str,16),pc+i.size]
        else:out=[pc+i.size]
        successors[pc]=out
        for dest in out:degree[dest]+=1
    state=dict(regs={r:z.BitVec('INPUT_'+r,32) for r in s.R},flags={flag:z.Bool('INPUT_'+flag) for flag in s.m.FLAGS})
    edges[0x40dc].append((z.BoolVal(True),state));todo=collections.deque([0x40dc]);visited=set();returns=[];reaches={}
    while todo:
        pc=todo.popleft();i=instructions[pc];inputs=edges[pc];visited.add(pc)
        assert inputs
        reach=z.simplify(z.Or(*[condition for condition,state in inputs]));merged={};reaches[pc]=reach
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
    return returns[0],len(visited),reaches
