"""Exact installed mapper value/ABI proof; no replacement or memory equivalence."""
import collections
import hashlib
import json
from pathlib import Path
import validate_compact_v56 as v
from recover_windows_v57x import FAT16
from v67_common import BASE,OUT,admit,sha


def merged_leaf_symbolic(view,label):
    nodes=v.decode_function(view);degree=collections.Counter();edges=collections.defaultdict(list);successors={}
    initial=dict(regs={r:v.z.BitVec('INPUT_'+r,32) for r in v.s.R},flags={f:v.z.Bool('INPUT_'+f) for f in v.s.m.FLAGS})
    z=v.z
    for pc,i in nodes.items():
        dest=[] if i.mnemonic=='ret' else ([int(i.op_str,16)] if i.mnemonic=='jmp' else
             [int(i.op_str,16),pc+i.size] if i.mnemonic in ['je','jne'] else [pc+i.size])
        successors[pc]=dest
        for d in dest:degree[d]+=1
        if i.mnemonic not in ['ret','lea']:
            memory=[o for o in i.operands if o.type==v.f.d.X86_OP_MEM]
            if memory:assert pc==0x40dc and i.bytes.hex()=='8b542404'
        assert all(0x40dc<=d<0x40dc+view.length for d in dest)
    edges[0x40dc]=[(z.BoolVal(True),initial)];queue=collections.deque([0x40dc]);seen=set();returns=[]
    def merge(incoming):
        answer={}
        for kind,names in [('regs',v.s.R),('flags',v.s.m.FLAGS)]:
            answer[kind]={}
            for key in names:
                value=incoming[-1][1][kind][key]
                for condition,s in reversed(incoming[:-1]):value=z.If(condition,s[kind][key],value)
                answer[kind][key]=z.simplify(value)
        return answer
    while queue:
        pc=queue.popleft();i=nodes[pc];seen.add(pc);incoming=edges[pc];state=merge(incoming)
        reach=z.simplify(z.Or(*[c for c,_ in incoming]))
        if i.mnemonic=='ret':state['regs']['esp']+=4;returns.append((reach,state));continue
        output=state if i.mnemonic in ['je','jne','jmp'] else v.apply(bytes(i.bytes),state,pc,label)
        for index,dest in enumerate(successors[pc]):
            condition=reach
            if i.mnemonic in ['je','jne']:
                taken=state['flags']['ZF'] if i.mnemonic=='je' else z.Not(state['flags']['ZF'])
                condition=z.And(reach,taken if index==0 else z.Not(taken))
            edges[dest].append((z.simplify(condition),output));degree[dest]-=1
            if degree[dest]==0:queue.append(dest)
    assert seen==set(nodes) and returns
    return z.simplify(z.Or(*[c for c,_ in returns])),merge(returns),nodes


def main(output_name='installed-msvcrt-value-contract',candidate_file=None):
    assert output_name.replace('-','').isalnum()
    out=OUT/output_name;assert not out.exists();admit(4<<20);out.mkdir()
    fs=FAT16(BASE/'disk.img')
    try:raw=fs.content('/WINNT.1/SYSTEM32/MSVCRT.DLL')
    finally:fs.close()
    digest=hashlib.sha256(raw).hexdigest();assert digest=='0a94de325d750e80463ea40e2731177f0f192fd1d7ce5807b185bb34f62af3f3'
    p=v.f.d.pefile.PE(data=raw);nodes={};todo=[0x1f14]
    while todo:
        pc=todo.pop()
        if pc in nodes:continue
        assert 0x1f14<=pc<0x1f87 or 0x120b3<=pc<0x120f5
        i=next(v.f.d.MD.disasm(p.get_data(pc,15),pc));nodes[pc]=i
        if i.mnemonic=='ret':continue
        if i.mnemonic.startswith('j'):
            assert i.mnemonic in ['je','jne','jmp'];todo.append(int(i.op_str,16))
            if i.mnemonic=='jmp':continue
        todo.append(pc+i.size)
    z=v.z;arg=z.BitVec('INSTALLED_ARGUMENT_DWORD',32)
    keys=[('regs',r) for r in v.s.R]+[('flags',f) for f in v.s.m.FLAGS]
    initial=dict(regs={r:z.BitVec('INPUT_'+r,32) for r in v.s.R},
                 flags={f:z.Bool('INPUT_'+f) for f in v.s.m.FLAGS},sp=0,
                 stack={offset:z.BitVec('PRIVATE_STACK_'+str(offset),32) for offset in range(-32,12,4)})
    edges=collections.defaultdict(list);degree=collections.Counter();successors={}
    for pc,i in nodes.items():
        dest=[] if i.mnemonic=='ret' else ([int(i.op_str,16)] if i.mnemonic=='jmp' else
             [int(i.op_str,16),pc+i.size] if i.mnemonic in ['je','jne'] else [pc+i.size])
        successors[pc]=dest
        for d in dest:degree[d]+=1
    edges[0x1f14]=[(z.BoolVal(True),initial)];queue=collections.deque([0x1f14]);seen=set();returns=[];events=[]
    while queue:
        pc=queue.popleft();i=nodes[pc];incoming=edges[pc];seen.add(pc)
        assert incoming and len({s['sp'] for _,s in incoming})==1
        reach=z.simplify(z.Or(*[c for c,_ in incoming]));state={}
        for kind,names in [('regs',v.s.R),('flags',v.s.m.FLAGS),('stack',initial['stack'])]:
            state[kind]={}
            for key in names:
                value=incoming[-1][1][kind][key]
                for condition,s in reversed(incoming[:-1]):value=z.If(condition,s[kind][key],value)
                state[kind][key]=z.simplify(value)
        state['sp']=incoming[0][1]['sp']
        if i.mnemonic=='ret':
            assert state['sp']==0 and i.op_str=='';state['regs']['esp']=state['regs']['esp']+4
            events.append(dict(RVA=pc,kind='return-address-read',entry_SP_offset=0,bytes=4));returns.append((reach,state));continue
        if i.mnemonic=='push':
            value=state['regs'].get(i.op_str)
            if value is None:value=z.BitVecVal(int(i.op_str,0)&0xffffffff,32)
            state['sp']-=4;assert -16<=state['sp']<0
            state['stack'][state['sp']]=value;state['regs']['esp']=state['regs']['esp']-4
            events.append(dict(RVA=pc,kind='private-stack-write',entry_SP_offset=state['sp'],bytes=4))
        elif i.mnemonic=='pop':
            state['regs'][i.op_str]=state['stack'][state['sp']]
            events.append(dict(RVA=pc,kind='private-stack-read',entry_SP_offset=state['sp'],bytes=4))
            state['sp']+=4;state['regs']['esp']=state['regs']['esp']+4
        elif pc==0x1f15:
            assert i.bytes.hex()=='8b5c2408' and state['sp']==-4
            state['regs']['ebx']=arg
            events.append(dict(RVA=pc,kind='argument-read',entry_SP_offset=4,bytes=4))
        elif i.mnemonic not in ['je','jne','jmp']:
            step=v.s.execute(bytes(i.bytes));assert not step['events'],'Unexpected data memory operation'
            pairs=[(z.BitVec(r,32),state['regs'][r]) for r in v.s.R]+[(z.Bool(f),state['flags'][f]) for f in v.s.m.FLAGS]
            for kind,names in [('regs',v.s.R),('flags',v.s.m.FLAGS)]:
                updated={}
                for key in names:
                    value=step[kind][key]
                    ufs=[(z.Bool(name),z.Bool('installed_'+hex(pc)+'_'+name)) for name in v.s.variables(value) if name.startswith('UF_')]
                    if ufs:value=z.substitute(value,*ufs)
                    updated[key]=z.simplify(z.substitute(value,*pairs))
                state[kind]=updated
        for index,dest in enumerate(successors[pc]):
            condition=reach
            if i.mnemonic in ['je','jne']:
                taken=state['flags']['ZF'] if i.mnemonic=='je' else z.Not(state['flags']['ZF'])
                condition=z.And(reach,taken if index==0 else z.Not(taken))
            edges[dest].append((z.simplify(condition),state));degree[dest]-=1
            if degree[dest]==0:queue.append(dest)
    assert seen==set(nodes) and len(returns)==1
    reached,state=returns[0];queries=[]
    def solve(name,condition,expected):
        solver=z.Solver();solver.set(timeout=15000);solver.add(condition)
        data=solver.to_smt2().encode();h=hashlib.sha256(data).hexdigest();(out/(name+'-'+h+'.smt2')).write_bytes(data)
        actual=solver.check();q=dict(name=name,result=str(actual),expected=expected,SHA256=h)
        if actual==z.unknown:q['reason_unknown']=solver.reason_unknown()
        if actual==z.sat:q['model']=str(solver.model())
        queries.append(q);(out/'queries-progress.json').write_text(json.dumps(queries,indent=2));assert str(actual)==expected
    prior=json.loads((OUT.parent/'performance-v66/msvcrt-contract-r2/contract.json').read_text())
    assert sha(prior['source'])==prior['source_SHA256'];private=v.f.d.pefile.PE(prior['source'])
    (covered,old),_=v.symbolic(private,'retained_private_original')
    expected=z.substitute(old['regs']['eax'],(z.BitVec('CONTROL_WORD',16),z.Extract(15,0,arg)))
    solve('domain',z.BoolVal(True),'sat')
    solve('installed-all-paths-return',z.Not(reached),'unsat')
    solve('private-mapper-domain',z.Not(covered),'unsat')
    solve('installed-full-DWORD-return-matches-private-low16',state['regs']['eax']!=expected,'unsat')
    zero_high=z.substitute(state['regs']['eax'],(arg,z.ZeroExt(16,z.Extract(15,0,arg))))
    solve('installed-upper16-do-not-affect-return',state['regs']['eax']!=zero_high,'unsat')
    solve('installed-nonvolatile-registers-and-SP',z.Or(*[state['regs'][r]!=initial['regs'][r] for r in ['ebx','ebp','esi','edi']],state['regs']['esp']!=initial['regs']['esp']+4),'unsat')
    solve('negative-control-return-bit',state['regs']['eax']!=(expected^1),'sat')
    adaptation=None
    if candidate_file:
        candidate=json.loads(Path(candidate_file).read_text());binary=bytes.fromhex(candidate['code'])
        assert candidate['installed_image_SHA256']==digest and candidate['entry_RVA']==0x1f14
        assert len(binary)==candidate['code_bytes']<=115
        class View:
            length=len(binary)
            def get_data(self,at,n):
                offset=at-0x40dc;assert 0<=offset<len(binary)
                return binary[offset:offset+n]
        nr,new,new_nodes=merged_leaf_symbolic(View(),'proposed_installed_mapper')
        pair=(z.BitVec('CALLER_STACK_WORD',32),arg)
        for kind in ['regs','flags']:
            new[kind]={key:z.simplify(z.substitute(value,pair)) for key,value in new[kind].items()}
        solve('adaptation-all-paths-return',z.Not(nr),'unsat')
        solve('adaptation-full-256-GPR-bits',z.Or(*[state['regs'][r]!=new['regs'][r] for r in v.s.R]),'unsat')
        solve('adaptation-five-defined-arithmetic-flags',z.Or(*[state['flags'][f]!=new['flags'][f] for f in v.s.m.FLAGS if f!='AF']),'unsat')
        solve('adaptation-negative-control-EAX-bit',state['regs']['eax']!=(new['regs']['eax']^1),'sat')
        adaptation=dict(candidate=str(candidate_file),candidate_SHA256=sha(candidate_file),
                        code_bytes=len(binary),original_hot_capacity=115,new_instructions=len(new_nodes),
                        argument_read_bytes=4,return_address_read_bytes=4,private_scratch_writes=0,
                        original_private_scratch_writes_removed=True,
                        instruction_fetch_pages_subset_of_original_hot_page=True,
                        all_256_GPR_bits_equal=True,five_defined_arithmetic_flags_equal=True,
                        AF_undefined_not_equated=True,actual_binary_modified=False,
                        memory_effect_entry_and_runtime_contracts_still_open=True)
    result=dict(status='INSTALLED_FULL_DWORD_RETURN_AND_CALLEE_SAVE_PROOF_PASS_NOT_A_REPLACEMENT',
                installed_image_SHA256=digest,entry_RVA=0x1f14,analysis_source_SHA256=sha(Path(__file__)),
                retained_private_contract_SHA256=sha(OUT.parent/'performance-v66/msvcrt-contract-r2/contract.json'),
                instructions=len(nodes),source_instructions=[dict(RVA=pc,bytes=i.bytes.hex(),text=i.mnemonic+' '+i.op_str) for pc,i in sorted(nodes.items())],
                queries=queries,actual_original_stack_events=events,
                argument_bits_unrestricted=32,initial_GPR_bits_unrestricted=256,
                original_frame_precondition='Valid private four-byte stack cells at entrySP-16 through entrySP+7; argument and return address do not alias scratch saves.',
                caller_upper_word_need_not_be_initialized=True,
                not_proven=['Replacement memory/stack event equivalence','Full volatile registers/flags at actual installed callers','All entry/relocation and occupied-byte closure','New installed-source alternative, native costs and stability'],
                replacement_generated=False,old_private_offsets_or_costs_transferred=False,
                public_API_or_x87_hardware_execution_repeated=False,system_integration_admitted=False)
    if adaptation:
        result.update(status='INSTALLED_ADAPTATION_FULL_GPR_DEFINED_FLAGS_PASS_MEMORY_ENTRY_WINDOWS_GATES_OPEN',
                      adaptation=adaptation,replacement_generated=True,
                      replacement_generated_only_as_bytes_not_installed=True)
    (out/'contract.json').write_text(json.dumps(result,indent=2));print(result['status'],len(nodes))
    return result


if __name__=='__main__':main()
