"""Normal CFG/dominance and conditional provenance for a concrete CRYPT32 caller.

Calls retain explicit nonvolatile-register preservation premises; allocation
dominance alone never proves post-call ownership or lifetime.
"""
import collections,json,inspect
from perf_storage_v59 import R,sha
from portable_arithmetic_proofs_v56 import dependency
from contracts_perf_v65 import dominators
O=R/'reports/performance-v65/consumers'

def main():
    O.mkdir(exist_ok=True);source=R/'reports/performance-v64/callers/crypt32.dll';p=dependency('pefile').PE(str(source));c=dependency('capstone');md=c.Cs(c.CS_ARCH_X86,c.CS_MODE_32);md.detail=True
    imports={i.address:dict(module=d.dll.decode(),name=i.name.decode() if i.name else None) for d in p.DIRECTORY_ENTRY_IMPORT for i in d.imports}
    def graph(entry,budget=10000):
        todo=[entry];ins={};edges={};calls=[];unresolved=[]
        while todo and len(ins)<budget:
            at=todo.pop()
            if at in ins:continue
            i=next(md.disasm(p.get_data(at,15),at,count=1),None)
            if i is None:unresolved.append(dict(RVA=at,reason='decode'));continue
            ins[at]=i;out=[]
            if i.group(c.CS_GRP_CALL):
                op=i.operands[0];target=op.imm if op.type==c.x86.X86_OP_IMM else None;ref=imports.get(op.mem.disp) if op.type==c.x86.X86_OP_MEM and not op.mem.base and not op.mem.index else None
                calls.append(dict(RVA=at,target=target,IAT=ref,assembly=i.mnemonic+' '+i.op_str))
            if i.group(c.CS_GRP_RET):pass
            elif i.group(c.CS_GRP_JUMP):
                if i.operands[0].type==c.x86.X86_OP_IMM:out.append(i.operands[0].imm)
                else:unresolved.append(dict(RVA=at,reason='indirect_jump'))
                if i.mnemonic!='jmp':out.append(at+i.size)
            elif i.mnemonic in ['int3','ud2','hlt']:unresolved.append(dict(RVA=at,reason='trap'))
            else:out.append(at+i.size)
            edges[at]=out;todo.extend(out)
        return ins,edges,calls,unresolved,todo
    import crypt_reference_contract_perf_v64 as previous
    code=inspect.getsource(previous.main);anchor='    record=dict(';assert code.count(anchor)==1
    code=code.split(anchor)[0]+'    return decoded\n';scope=dict(previous.__dict__);exec(compile(code,'v65-read-only-reuse-of-source-bound-reference-CFG','exec'),scope);all_ins=scope['main']()
    entries={p.OPTIONAL_HEADER.AddressOfEntryPoint}|{s.address for s in p.DIRECTORY_ENTRY_EXPORT.symbols if not s.forwarder}
    reverse=collections.defaultdict(list)
    for at,i in all_ins.items():
        if i.group(c.CS_GRP_CALL) and i.operands[0].type==c.x86.X86_OP_IMM:entries.add(i.operands[0].imm)
        ends=i.group(c.CS_GRP_RET) or i.mnemonic in ['int3','ud2','hlt']
        if i.group(c.CS_GRP_JUMP):
            if i.operands[0].type==c.x86.X86_OP_IMM:reverse[i.operands[0].imm].append(at)
            if i.mnemonic=='jmp':ends=True
        if not ends and at+i.size in all_ins:reverse[at+i.size].append(at)
    discovered={}
    for consumer in [0x2be01,0x2be16]:
        todo=[consumer];seen=set();found=set()
        while todo:
            at=todo.pop()
            if at in seen:continue
            seen.add(at)
            if at in entries:found.add(at);continue
            todo.extend(reverse[at])
        discovered[consumer]=sorted(found)
    rows=[]
    roots=sorted({0xff14,0x16f77,0x4b90,0x16fda,0x2b9c8}|{x for values in discovered.values() for x in values})
    for root in roots:
        ins,edges,calls,unknown,todo=graph(root);dom=dominators(edges,root);targets=[x for x in calls if x['target']==0xd55c];allocation=[x for x in calls if x['target']==0x16f77]
        facts=[]
        for target in targets:
            pc=target['RVA'];previous=next((i for i in ins.values() if i.address+i.size==pc),None)
            reg=None
            if previous and previous.mnemonic=='push' and previous.operands[0].type==c.x86.X86_OP_REG:reg=previous.reg_name(previous.operands[0].reg)
            fact=dict(call_RVA=pc,pushed_register=reg,allocation_calls_dominating=[a['RVA'] for a in allocation if a['RVA'] in dom.get(pc,set())],argument_producer=None,intervening_calls=[],all_entries_closed=False,lifetime_closed=False)
            if reg:
                # Reach backward over the CFG, not an arbitrary byte window.
                predecessors=collections.defaultdict(list)
                for a,bs in edges.items():
                    for b in bs:predecessors[b].append(a)
                frontier=list(predecessors[previous.address]);seen=set();definitions=[];conditional_calls=[]
                while frontier and len(seen)<len(ins)+1:
                    at=frontier.pop()
                    if at in seen:continue
                    seen.add(at);i=ins[at];_,written=i.regs_access()
                    if i.group(c.CS_GRP_CALL):conditional_calls.append(at)
                    if reg in {i.reg_name(x) for x in written}:
                        definitions.append(dict(RVA=at,assembly=i.mnemonic+' '+i.op_str));continue
                    frontier.extend(predecessors[at])
                fact['reaching_full_register_definition_hints']=definitions;fact['intervening_calls']=sorted(set(conditional_calls));fact['callee_preservation_premises_closed']=not conditional_calls
                if len(definitions)==1:
                    definition=ins[definitions[0]['RVA']]
                    if definition.mnemonic=='mov' and definition.operands[1].type==c.x86.X86_OP_REG and definition.reg_name(definition.operands[1].reg)=='eax':
                        pred=predecessors[definition.address]
                        if len(pred)==1 and ins[pred[0]].group(c.CS_GRP_CALL):
                            call=next(x for x in calls if x['RVA']==pred[0]);fact['argument_producer']=call;fact['producer_dominates_consumer']=call['RVA'] in dom.get(pc,set());fact['fact_scope']='Conditional on every intervening callee preserving the full pushed register; no lifetime inference.'
            facts.append(fact)
        row=dict(entry_RVA=root,instructions=[dict(RVA=i.address,bytes=i.bytes.hex(),assembly=i.mnemonic+' '+i.op_str) for i in sorted(ins.values(),key=lambda x:x.address)],normal_edges={str(a):b for a,b in edges.items()},calls=calls,unresolved=unknown,pending_budget=todo,consumer_facts=facts,exception_edges_modeled=False,all_entries_closed=False)
        rows.append(row);print('CONSUMER_CFG',hex(root),len(ins),'calls',len(calls),'consumers',len(facts),flush=True)
    result=dict(source=str(source),source_SHA256=sha(source),analysis_SHA256=sha(__file__),graphs=rows,discovered_consumer_entries=discovered,normal_only=True,ownership_certified=False,production_promoted=False)
    (O/'origins-r2.json').write_text(json.dumps(result,indent=2))

if __name__=='__main__':main()
