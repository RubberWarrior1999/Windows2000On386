"""All known-entry NE multiply instructions; retain real16-bit container facts."""
import collections,inspect,json,sys
from pathlib import Path
import constant_fold_v56 as f
import arithmetic_knownbits_v56 as k
sys.path.insert(0,str(f.s.prior.NT4))
import lea_preconditions_v27 as legacy

def main():
    source=inspect.getsource(legacy.ne_graph).replace("if target:roots[target[0]].add(target[1]);q['internal_target']=target","if target:q['internal_target']=target")
    ns=dict(legacy.__dict__);exec(compile(source,'v56-NE-real-entry-graph','exec'),ns)
    rows=json.loads((f.R/'reports/lea-mov-v52/legacy.json').read_text())['modules'];modules=[];all_constants=[]
    for row in rows:
        try:
            raw=Path(row['source']).read_bytes();assert f.d.sha(raw)==row['sha256'];parsed=ns['ne_graph'](raw)
        except (OSError,ValueError,IndexError,KeyError) as exc:
            modules.append(dict(module=row['resident_module_name'],sha256=row['sha256'],status='SOURCE_OR_MODEL_REJECTED',reason=str(exc)));continue
        counts=collections.Counter();constants=[];graphs=[]
        for seg,g in parsed['graphs'].items():
            ins=g['instructions'];pred=collections.defaultdict(set);succ={};roots=set(g['roots'])&set(ins)
            for relocation in parsed['relocations']:
                target=relocation.get('internal_target')
                if target and target[0]==seg and target[1] in ins:roots.add(target[1])
            for at,i in ins.items():
                counts[i.mnemonic]+=i.mnemonic in ['mul','imul'];op=i.mnemonic;out=[]
                if op not in ['ret','retf','iret','iretd','hlt','int3','ljmp']:
                    if op.startswith(('j','loop')) and len(i.operands)==1 and i.operands[0].type==2:out.append(i.operands[0].imm)
                    if op!='jmp':out.append(at+i.size)
                succ[at]=[pc for pc in out if pc in ins]
                for pc in succ[at]:pred[pc].add(at)
            incoming={at:k.TOP for at in roots};todo=collections.deque(roots);queued=set(todo);updates=0
            def transfer(i,state):return k.TOP if i.mnemonic in ['lcall','ljmp','int','into'] else k.transfer(i,state)
            while todo:
                at=todo.popleft();queued.remove(at);output=transfer(ins[at],incoming[at]);updates+=1
                if updates>400000:break
                for dest in succ[at]:
                    merged=k.join(incoming.get(dest),output)
                    if merged!=incoming.get(dest):
                        incoming[dest]=merged
                        if dest not in queued:todo.append(dest);queued.add(dest)
            complete=updates<=400000 and not todo
            if complete:
                for at,state in incoming.items():
                    i=ins[at];product=k.multiplication(i,state)
                    if product and product['resolved']:
                        constants.append(dict(module=row['resident_module_name'],source=row['source'],source_sha256=row['sha256'],segment=seg,offset=at,
                            file_offset=g['segment']['file_offset']+at,mode=g['segment']['mode'],bytes=bytes(i.bytes).hex(),assembly=i.mnemonic+' '+i.op_str,
                            product=product,unknown_high_register_bits_not_assumed_zero=True,
                            admission='DISCOVERY_ONLY: descriptors, aliases, all segment entries, flags and runtime costs not certified'))
            graphs.append(dict(segment=seg,mode=g['segment']['mode'],rooted_instructions=len(ins),fixed_point_complete=complete,updates=updates,
                unresolved_indirect_jumps=len(g['unresolved_jumps'])))
        modules.append(dict(module=row['resident_module_name'],source=row['source'],sha256=row['sha256'],MUL_IMUL={x:counts[x] for x in ['mul','imul']},graphs=graphs,
            constant_multiplications=constants));all_constants.extend(constants)
        if len(modules)%10==0:print('LEGACY CONST',len(modules),'/',len(rows),len(all_constants),flush=True)
    f.s.v.dump(f.O/'legacy-constants.json',dict(status='COMPLETED_KNOWN_NE_ENTRY_DISCOVERY_NOT_ADMISSION',modules=modules,constant_multiplications=all_constants,
        module_count=len(modules),no_32bit_CS_PIT_timings_assigned_to16bit_CS=True,descriptors_and_aliases_not_assumed=True,production_approved=0,ISO_changes=0))
    print('LEGACY CONSTANT COMPLETE',len(modules),len(all_constants),flush=True)

if __name__=='__main__':main()
