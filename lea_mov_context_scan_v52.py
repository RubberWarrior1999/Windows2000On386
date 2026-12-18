"""Actual priority PE contexts: constant propagation and register correlations.

Each bounded prefix is an unchanged unique-predecessor chain in the known CFG.
Unknown state is used at every cut; no branch or indirect-entry fact is assumed.
"""
import inspect,json,time,collections
import validate_boolean_candidates_v45 as v
import lea_mov_v52 as lm
from prefix_semantic_catalog_v48 import semantics
import audit_operand_prefixes_v48 as inv
O=lm.O
def main():
    source=inspect.getsource(v.static_index);source=source[:source.index('    linear = d.Cs')]+source[source.index('    relocs = []'):]
    source=source.replace("and ' ' not in args","and ' ' not in args and ':' not in args")
    ns=dict(v.__dict__);exec(compile(source,'v52-context-code-authority','exec'),ns)
    model=semantics();sources=json.loads((inv.O/'sources.json').read_text())['PE_modules'];rows=[r for r in sources if r['module'] in inv.PRIORITY]
    summaries=[];sites=[]
    for row in rows:
        raw=v.Path(row['path']).read_bytes();p=v.d.pefile.PE(data=raw,fast_load=True);p.parse_data_directories(directories=[0,1,5])
        graph,bad,data,unknown,targets,relocs=ns['static_index'](p,row['sha256']);pred=collections.defaultdict(set)
        entries={p.OPTIONAL_HEADER.AddressOfEntryPoint}|{e.address for e in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if not e.forwarder}
        entries|=v.parent_entries().get(row['sha256'],set())
        for at,(size,op,args) in graph.items():
            target=int(args,16) if args.startswith('0x') and all(c not in args for c in [',',' ',':']) else None
            if op in ['ret','retf','iret','iretd','hlt','int','int3','ud2']:continue
            if op=='call':
                if target is not None:entries.add(target)
                if at+size in graph:pred[at+size].add(at)
            elif op.startswith(('j','loop')):
                if target in graph:pred[target].add(at)
                if op!='jmp' and at+size in graph:pred[at+size].add(at)
            elif at+size in graph:pred[at+size].add(at)
        count=0;proved=0;nonconstant=0;no_length=0
        for at,(size,op,args) in graph.items():
            if op!='lea':continue
            old=p.get_data(at,size);oi=next(v.d.MD.disasm(old,at));m=oi.operands[1].mem
            if not m.base and not m.index:continue
            if (bool(m.base)^bool(m.index)) and m.disp==0 and (not m.index or m.scale==1):continue
            if any(x not in [0,0x66,0x67] for x in oi.prefix):continue
            chain=[];cursor=at;seen={at}
            for depth in range(8):
                if cursor in entries or len(pred[cursor])!=1:break
                prev=next(iter(pred[cursor]));n,op0,args0=graph[prev]
                if prev in seen or op0.startswith(('j','loop','call')):break
                piece=p.get_data(prev,n)
                try:model(piece)
                except (ValueError,lm.z.Z3Exception):break
                chain.insert(0,(prev,piece));seen.add(prev);cursor=prev
            if not chain:continue
            context=b''.join(b for pc,b in chain)
            try:state,flags,undefined=model(context)
            except (ValueError,lm.z.Z3Exception):continue
            count+=1;registers=[state[r] for r in lm.R32];value=lm.z.simplify(lm.lea_value(oi,registers));constant=value.as_long() if lm.z.is_bv_value(value) else None
            options=lm.alternatives(old,32,constant)
            if not options:no_length+=1;continue
            accepted=[]
            for new in options:
                ni=next(v.d.MD.disasm(new,at));s=ni.operands[1]
                candidate=lm.q.BV(s.imm,oi.operands[0].size*8) if s.type==v.d.X86_OP_IMM else lm.regval(ni.reg_name(s.reg),registers)
                if candidate.size()<value.size():candidate=lm.z.ZeroExt(value.size()-candidate.size(),candidate)
                if not lm.z.is_true(lm.z.simplify(value==candidate)):continue
                proof=lm.prove(old,new,32,registers)
                assert proof['result']=='unsat';query=proof.pop('query');folder=O/'context-proofs';folder.mkdir(exist_ok=True)
                path=folder/(row['sha256']+'-%x-%s.smt2'%(at,new.hex()));path.write_text(query)
                proof.update(query=str(path),sha256=v.d.sha(path.read_bytes()));accepted.append(proof)
            if accepted:
                proved+=1;sites.append(dict(module=row['module'],source_sha256=row['sha256'],source=row['path'],rva=at,
                    original=old.hex(),asm=oi.mnemonic+' '+oi.op_str,constant=constant,
                    context=[dict(rva=pc,bytes=b.hex()) for pc,b in chain],context_cut_arbitrary_state=True,
                    unique_known_predecessors=True,alternatives=accepted,unknown_indirect_jumps=len(unknown),
                    production_approved=False,release='All indirect entries, relocation/overlap, exact exception and CPU profitability gates remain required.'))
            else:nonconstant+=1
        summaries.append(dict(module=row['module'],sha256=row['sha256'],contexts_examined=count,constant_or_correlation_sites=proved,
            unproved_contexts=nonconstant,no_same_size_alternative=no_length))
        print('CONTEXT',row['module'],count,proved,flush=True)
    v.dump(O/'real-contexts.json',dict(status='COMPLETE_PRIORITY_BOUNDED_CONTEXT_RESEARCH',modules=summaries,sites=sites,
        scope='Up to8 unchanged pure-register predecessors with unique known incoming edges; arbitrary state at cuts. Constants, partial registers, masks, shifts and algebraic correlations are propagated. Branch constraints and indirect closure are not assumed in this pass.',
        exhaustive_whole_binary_symbolic_paths=False,production_approved=0,ISO_changes=0))
if __name__=='__main__':main()
