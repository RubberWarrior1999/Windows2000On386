"""Progressive real known-root windows, bounded by window/family/module budgets."""
import collections,inspect,json,time
import superopt_ssa_v55 as s
import superopt_chains_v55 as dp
import audit_operand_prefixes_v48 as inv
v=s.v;d=s.d;O=s.O
ALLOWED={'lea','mov','movzx','movsx','add','sub','inc','dec','neg','imul','mul','shl','sal','shr','sar','shld','shrd','rol','ror','and','or','xor','not','cmp','test'}
class Exhausted(Exception):pass
def main():
    source=inspect.getsource(v.static_index);source=source[:source.index('    linear = d.Cs')]+source[source.index('    relocs = []'):]
    source=source.replace("and ' ' not in args","and ' ' not in args and ':' not in args")
    ns=dict(v.__dict__);exec(compile(source,'v55-real-code-graph','exec'),ns)
    rows=json.loads((inv.O/'sources.json').read_text())['PE_modules'];rows=[r for r in rows if r['module'] in inv.PRIORITY]
    modules=[];sites=[];family_usage=collections.Counter();family_time=collections.Counter();budgets=dict(s.BUDGET,module_seconds=40,module_windows=12,family_nodes=80000,family_seconds=120,family_hypothesis_queries=512,family_equivalence_proofs=256,window_hypothesis_queries=64,window_equivalence_proofs=24)
    for row in rows:
        p=d.pefile.PE(row['path'],fast_load=True);p.parse_data_directories(directories=[0,1,5])
        graph,bad,metadata,unknown,targets,relocs=ns['static_index'](p,row['sha256']);leaders=set(targets);decoded={}
        for at,(size,op,args) in graph.items():
            if op.startswith(('j','call','loop')):
                leaders.add(at+size)
                if args.startswith('0x') and all(c not in args for c in [',',' ',':']):leaders.add(int(args,16))
            if op in ALLOWED and (op=='lea' or '[' not in args):
                i=next(d.MD.disasm(p.get_data(at,size),at))
                if i.mnemonic=='lea' or all(o.type!=d.X86_OP_MEM for o in i.operands):decoded[at]=i
        chunks=[];chunk=[]
        for at,i in sorted(decoded.items()):
            if chunk and (at!=chunk[-1].address+chunk[-1].size or at in leaders):chunks.append(chunk);chunk=[]
            chunk.append(i)
        if chunk:chunks.append(chunk)
        queues=collections.defaultdict(list);counts=collections.Counter();seen=set()
        for chunk in chunks:
            for end in range(3,len(chunk)+1):
                for width in range(3,min(16,end)+1):
                    counts[str(width)]+=1;window=chunk[end-width:end]
                    if window[-1].mnemonic!='cmp':continue
                    blob=b''.join(bytes(i.bytes) for i in window)
                    if blob in seen:continue
                    seen.add(blob);ops=[i.mnemonic for i in window]
                    # Unknown stack observations, ambiguous starts and loader
                    # constants stay blocked rather than guessed as scratch.
                    if any(i.address in bad or 'esp' in [i.reg_name(r) for r in i.regs_access()[1]] for i in window):continue
                    tier='3-5' if width<=5 else '6-8' if width<=8 else '9-16'
                    family='MUL' if 'mul' in ops else 'IMUL' if 'imul' in ops else 'DOUBLE_SHIFT' if any(x in ops for x in ['shld','shrd']) else 'LEA' if 'lea' in ops else 'BOOLEAN_ARITHMETIC'
                    score=ops.count('mul')*120+ops.count('imul')*100+sum(x in ['shld','shrd'] for x in ops)*20+width+len(blob)*0.1
                    queues[tier].append((score,window,blob,family))
            following=graph.get(chunk[-1].address+chunk[-1].size,(0,'',''))[1]
            if 3<=len(chunk)<=32 and chunk[-1].mnemonic=='cmp' and chunk[0].address in leaders and following.startswith('j'):
                blob=b''.join(bytes(i.bytes) for i in chunk);ops=[i.mnemonic for i in chunk]
                family='MUL' if 'mul' in ops else 'IMUL' if 'imul' in ops else 'LEA' if 'lea' in ops else 'BOOLEAN_ARITHMETIC'
                queues['BASIC_BLOCK'].append((len(chunk)+ops.count('imul')*100+ops.count('mul')*120,chunk,blob,family))
        selected=[];dedup=set()
        for tier,quota in [('3-5',4),('6-8',3),('9-16',3),('BASIC_BLOCK',2)]:
            for score,window,blob,family in sorted(queues[tier],key=lambda x:-x[0]):
                if blob in dedup:continue
                selected.append((tier,window,blob,family));dedup.add(blob);quota-=1
                if quota==0:break
        begin=time.monotonic();completed=0;results=[]
        for tier,window,blob,family in selected:
            if time.monotonic()-begin>=40:break
            start=window[0].address;end=window[-1].address+window[-1].size
            if any(i.address in bad or 'esp' in [i.reg_name(r) for r in i.regs_access()[1]] for i in window):
                results.append(dict(tier=tier,rva=start,status='STACK_OR_AMBIGUOUS_CODE_PROOF_REQUIRED'));continue
            if family_time[family]>=120:
                results.append(dict(tier=tier,rva=start,status='FAMILY_TIME_BUDGET_EXHAUSTED'));continue
            relocation=[r for r in relocs if r<end and r+4>start]
            if relocation:
                results.append(dict(tier=tier,rva=start,original=blob.hex(),family=family,status='LOADER_DELTA_PRECONDITION_NOT_PROVED',relocations=relocation));continue
            local=collections.Counter();window_begin=time.monotonic();limit=s.BUDGET['window_3_5_nodes'] if len(window)<=5 else s.BUDGET['window_6_8_nodes'] if len(window)<=8 else s.BUDGET['window_9_16_nodes']
            def guard(kind):
                local[kind]+=1;family_usage[(family,kind)]+=1
                if time.monotonic()-begin>=40 or time.monotonic()-window_begin>=25:raise Exhausted('Time budget')
                if local['node']>limit or family_usage[(family,'node')]>80000:raise Exhausted('Node budget')
                if local['hypothesis']>64 or local['proof']>24:raise Exhausted('SMT budget')
                if family_usage[(family,'hypothesis')]>512 or family_usage[(family,'proof')]>256:raise Exhausted('Family SMT budget')
            s.BUDGET_GUARD=guard
            s.PROOF_CONTEXT=dict(module=row['module'],source_sha256=row['sha256'],rva=start,original=blob.hex(),tier=tier)
            try:
                result=dp.optimize(blob);state=s.ssa(blob)
                entry=dict(module=row['module'],source=row['path'],source_sha256=row['sha256'],rva=start,tier=tier,
                    original=blob.hex(),assembly=[i.mnemonic+' '+i.op_str for i in window],SSA=state,alternatives=result['alternatives'],
                    budgets_used=dict(local),known_rooted_instructions=True,all_input_preconditions='SAT true; no external register assumption',
                    unknown_indirect_jumps=len(unknown),known_interior_entries=[i.address for i in window[1:] if i.address in leaders],
                    relocations=relocation,production_approved=False,
                    outstanding=['All indirect/shared entry closure','Concrete relocation/occupancy/layout map','Whole placed block costs','Fault recovery and Windows validation'])
                sites.append(entry);results.append(dict(rva=start,tier=tier,status='SMT_PROVED_ALTERNATIVES' if entry['alternatives'] else 'NO_PROVED_ALTERNATIVE',alternatives=len(entry['alternatives'])));completed+=1
            except Exhausted as e:results.append(dict(rva=start,tier=tier,original=blob.hex(),family=family,status='SEARCH_BUDGET_EXHAUSTED',reason=str(e),counts=dict(local)))
            except (ValueError,s.z.Z3Exception) as e:results.append(dict(rva=start,tier=tier,original=blob.hex(),family=family,status='MODEL_UNSUPPORTED_RETAIN_ORIGINAL',reason=str(e)))
            finally:s.BUDGET_GUARD=None;family_time[family]+=time.monotonic()-window_begin
        modules.append(dict(module=row['module'],sha256=row['sha256'],rooted_windows_by_length=dict(counts),
            selected=len(selected),completed=completed,results=results,elapsed_synthesis_seconds=time.monotonic()-begin))
        s.v.dump(O/'real-progress.json',dict(completed_modules=len(modules),total_modules=len(rows),modules=modules,sites=sites))
        print('REAL SSA',row['module'],len(selected),completed,sum(len(x['alternatives']) for x in sites if x['source_sha256']==row['sha256']),flush=True)
    s.v.dump(O/'real-catalog.json',dict(status='COMPLETE_BUDGETED_PRIORITY_SSA_RESEARCH',budgets=budgets,modules=modules,sites=sites,
        family_usage=[dict(family=k[0],resource=k[1],used=v) for k,v in family_usage.items()],
        runtime_frequency_profile_available=False,static_priority_not_runtime_hotness=True,
        source_scope='Known PE entry/export/direct-flow roots; appended .386 payload bodies require their existing independent manifests. Memory/stack/atomic transformations are not silently admitted.',
        production_approved=0,actual_bytes_recovered=0,ISO_changes=0))
if __name__=='__main__':main()
