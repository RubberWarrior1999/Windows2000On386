"""All PE known roots: unconditional same-length LEA/MOV, relocations and entries.

Conditional branch facts are never manufactured from linear predecessor bytes.
"""
import inspect,json,time
import validate_boolean_candidates_v45 as v
import lea_mov_v52 as lm
O=lm.O
def main():
    O.mkdir(exist_ok=True);source=inspect.getsource(v.static_index)
    source=source[:source.index('    linear = d.Cs')]+source[source.index('    relocs = []'):]
    source=source.replace("and ' ' not in args", "and ' ' not in args and ':' not in args")
    ns=dict(v.__dict__);exec(compile(source,'v52-rooted-index','exec'),ns)
    rows=json.loads((v.R/'reports/operand-prefix-v48/sources.json').read_text())['PE_modules']
    results=[];sites=[];begin=time.monotonic();lea_count=0
    for n,row in enumerate(rows):
        raw=v.Path(row['path']).read_bytes();assert v.d.sha(raw)==row['sha256']
        p=v.d.pefile.PE(data=raw,fast_load=True);p.parse_data_directories(directories=[0,1,5])
        roots,bad,data,unknown,targets,relocs=ns['static_index'](p,row['sha256']);found=[];local_lea=0
        # Every known direct incoming target, including calls and fall-through
        # instruction starts, is retained. A later whole-image reference pass
        # remains required before production approval.
        for at,(size,op,args) in roots.items():
            if op!='lea':continue
            lea_count+=1;local_lea+=1;blob=p.get_data(at,size);i=next(v.d.MD.disasm(blob,at));m=i.operands[1].mem
            absolute=not m.base and not m.index
            simple=(bool(m.base)^bool(m.index)) and m.disp==0 and (not m.index or m.scale==1)
            if not absolute and not simple:continue
            if any(x not in [0,0x66,0x67] for x in i.prefix):continue
            accepted=[]
            for new in lm.alternatives(blob):
                ni=next(v.d.MD.disasm(new,at))
                if absolute and ni.operands[1].type!=v.d.X86_OP_IMM:continue
                if simple:
                    if ni.operands[1].type!=v.d.X86_OP_REG:continue
                    src=i.reg_name(m.base or m.index);destsrc=ni.reg_name(ni.operands[1].reg)
                    if src.removeprefix('e')!=destsrc.removeprefix('e'):continue
                result=lm.prove(blob,new)
                if result['result']!='unsat':continue
                query=result.pop('query');directory=O/'site-proofs';directory.mkdir(exist_ok=True)
                path=directory/(row['sha256']+'-%x-%s.smt2'%(at,new.hex()));path.write_text(query)
                fields=result['relocation_offsets'];overlap=[x for x in relocs if x<at+size and x+4>at]
                relocation_ok=not overlap or (fields['old_disp']==fields['new_imm'] and fields['old_disp_size']==fields['new_imm_size']==4 and overlap==[at+fields['old_disp']])
                result.update(query=str(path),sha256=v.d.sha(path.read_bytes()),relocation_RVAs=overlap,
                    relocation_identity_preserved=relocation_ok)
                accepted.append(result)
            if accepted:
                item=dict(module=row['module'],source=row['path'],source_sha256=row['sha256'],rva=at,
                    old=blob.hex(),old_asm=i.mnemonic+' '+i.op_str,rooted_code=True,ambiguous=at in bad,
                    unresolved_indirect_jumps=len(unknown),alternatives=accepted,production_approved=False,
                    release_gates=['Full linear/direct and relocated/raw interior-reference census','Indirect target/overlap/shared-code proof','Exact layout exception evidence for this site','Independent CPU selection and Windows validation'])
                found.append(item);sites.append(item)
        results.append(dict(module=row['module'],sha256=row['sha256'],rooted_instructions=len(roots),rooted_LEA=local_lea,
            unconditional_same_size_LEA_MOV_sites=len(found)))
        if n%50==0 or found:
            v.dump(O/'progress.json',dict(completed=n+1,total=len(rows),rooted_LEA_count=lea_count,sites=sites,modules=results))
            print('LEA MOV',n+1,'/',len(rows),'sites',len(sites),'elapsed',round(time.monotonic()-begin),flush=True)
    v.dump(O/'sites.json',dict(status='COMPLETE_KNOWN_ROOT_UNCONDITIONAL_RESEARCH_NOT_INTEGRATION',
        modules=results,sites=sites,rooted_LEA_count=lea_count,elapsed_seconds=time.monotonic()-begin,
        conditional_context_search='Only separate formal fixtures; this production pass admits no state assumptions. No claim of exhaustive branch-sensitive simplification.',
        root_scope='PE entry/exports/prior known resumes and direct near flow, with metadata excluded. Existing appended .386 bodies require independent entry manifests.',
        production_approved=0,prefixes_eliminated=0,bytes_recovered=0,ISO_changes=0))
    print('LEA MOV COMPLETE',len(rows),lea_count,len(sites),flush=True)
if __name__=='__main__':main()
