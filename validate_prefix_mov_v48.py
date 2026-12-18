"""All-input MOVZX/MOVSX upper-half proofs with rooted, all-entry admission.

MOV memory sources keep identical effective addresses, segments and 16-bit
access width; runtime fault/debug and timing gates remain separate.
"""
import collections
import gzip
import json
import sys
from pathlib import Path
import direct_386_backend as d
import boolean_algebra_v43 as q
from validate_boolean_candidates_v45 import static_index
from audit_strength_v42 import forbidden_windows
O=d.R/'reports/operand-prefix-v48'
FAMILIES={v:k for k,v in dict(eax='ax',ebx='bx',ecx='cx',edx='dx',esi='si',edi='di',ebp='bp',esp='sp').items()}


def main():
    sources=json.loads((O/'sources.json').read_text());limit=int(sys.argv[1]) if len(sys.argv)>1 else len(sources['PE_modules'])
    dest=O/'MOV-validation';dest.mkdir(exist_ok=True);(dest/'proofs').mkdir(exist_ok=True)
    totals=collections.Counter();modules=[];accepted=[];rejections=[]
    for row in sources['PE_modules'][:limit]:
        path=O/'images'/(row['sha256']+'-v2.json.gz')
        if not path.exists():continue
        with gzip.open(path,'rt') as f:inventory=json.load(f)
        possible=[]
        for c in inventory['MOV_candidates']:
            # With no full-width definition in the bounded predecessor window,
            # its upper half stays an independent input. A 16-bit write cannot
            # establish a zero/sign precondition for all arbitrary entries.
            full_definition=False
            for previous in c['prior']:
                text=previous['asm'];op=text.split(' ',1)[0]
                args=text.split(' ',1)[1].split(', ') if ' ' in text else []
                if op not in ('cmp','test','bt') and args and (args[0]==c['destination'] or op=='xchg' and c['destination'] in args):full_definition=True
            if not full_definition:
                totals['upper_half_unconstrained_in_bounded_context']+=1
                continue
            # Every prefix is unchanged. Try a bounded suffix beginning at an
            # ordinary instruction, rather than asserting a guessed liveness.
            for start in reversed(range(len(c['prior']))):
                previous=c['prior'][start:]
                if not previous or previous[-1]['rva']+previous[-1]['size']!=c['rva']:continue
                prefix=bytes.fromhex(''.join(x['bytes'] for x in previous))
                try:regs,flags,undefined=q.model(prefix)
                except Exception:continue
                old_ins=next(d.MD.disasm(bytes.fromhex(c['bytes']),c['rva']));src=old_ins.operands[1]
                if src.type==d.X86_OP_REG:
                    reg=old_ins.reg_name(src.reg)
                    if reg not in FAMILIES:continue
                    value=q.z.Extract(15,0,regs[FAMILIES[reg]])
                else:value=q.z.BitVec('memory_word_at_exact_original_EA',16)
                high=q.z.Extract(31,16,regs[c['destination']])
                choices=[('movzx',high==0),('movsx',high==q.z.If(q.z.Extract(15,15,value)==1,q.BV(0xffff,16),q.BV(0,16)))]
                for op,condition in choices:
                    satisfiable=q.z.Solver();satisfiable.add(condition)
                    if satisfiable.check()!=q.z.sat:continue
                    proof=q.z.Solver();proof.add(q.z.Not(condition));answer=proof.check()
                    if answer!=q.z.unsat:continue
                    body=op+' '+c['destination']+', '+old_ins.op_str.split(',',1)[1].strip()
                    try:new=d.asm(body,c['rva'])
                    except Exception:continue
                    if len(new)!=len(bytes.fromhex(c['bytes'])):
                        totals['different_length_forms_not_admitted']+=1;continue
                    ni=next(d.MD.disasm(new,c['rva']));assert ni.mnemonic==op and ni.operands[1].size==2
                    assert ni.reg_name(ni.operands[0].reg)==c['destination'] and 0x66 not in ni.prefix
                    assert ni.operands[1].type==src.type
                    if src.type==d.X86_OP_REG:assert ni.operands[1].reg==src.reg
                    if src.type==d.X86_OP_MEM:
                        a,b=src.mem,ni.operands[1].mem
                        assert (a.segment,a.base,a.index,a.scale,a.disp)==(b.segment,b.base,b.index,b.scale,b.disp)
                        assert old_ins.addr_size==ni.addr_size and old_ins.disp_offset==ni.disp_offset and old_ins.disp_size==ni.disp_size
                    name='%s-%x-%s'%(row['sha256'][:16],c['rva'],op)
                    query=dest/'proofs'/(name+'.smt2');query.write_text(proof.to_smt2())
                    possible.append(dict(module=row['module'],source=row['path'],source_sha256=row['sha256'],
                         rva=c['rva'],old=c['bytes'],new=new.hex(),old_asm=c['asm'],new_asm=body,
                         context_rva=previous[0]['rva'],unchanged_prefix=prefix.hex(),source_kind=c['source_kind'],
                         upper_half_proof='All-input UNSAT for counterexample to '+op+' precondition',precondition_satisfiable=True,
                         proof=str(query),proof_sha256=d.sha(query.read_bytes()),
                         memory_read_bits=16 if src.type==d.X86_OP_MEM else 0,
                         memory_EA_segments_access_order_preserved=src.type==d.X86_OP_MEM,
                         flags='Neither MOV nor MOVZX/MOVSX changes EFLAGS; identical unchanged predecessor semantics',
                         lengths_preserved=True,source_instruction_boundaries_preserved=True))
                if any(x['rva']==c['rva'] for x in possible):break
        if not possible:
            modules.append(dict(module=row['module'],sha256=row['sha256'],MOV_discoveries=len(inventory['MOV_candidates']),formal=0,static=0));continue
        raw=Path(row['path']).read_bytes();assert d.sha(raw)==row['sha256'];p=d.pefile.PE(data=raw)
        rooted,bad,data,unknown,targets,relocs=static_index(p,row['sha256']);protected=forbidden_windows(row['module']);good=0
        for candidate in possible:
            lo=candidate['context_rva'];hi=candidate['rva']+len(bytes.fromhex(candidate['old']));reasons=[]
            code=bytes.fromhex(candidate['unchanged_prefix']+candidate['old']);ins=list(d.MD.disasm(code,lo))
            if any(i.address not in rooted or i.address in bad for i in ins):reasons.append('Not entirely unambiguous rooted code')
            if any(lo<t<hi for t in targets):reasons.append('Entry into context invalidates predecessor invariant')
            if any(lo<end and hi>begin for begin,end in data+protected):reasons.append('Overlaps PE data or an existing compatibility patch')
            if lo//4096!=(hi-1)//4096:reasons.append('Instruction-fetch page boundary requires separate prefix-state contract')
            if any(lo<r+4 and hi>r for r in relocs):reasons.append('Instruction relocation requires emitted-layout validation')
            candidate.update(static_reasons=reasons,unresolved_indirect_edges_in_image=len(unknown),
                             status='FORMAL_AND_KNOWN_ENTRY_PASS_NOT_INTEGRATED' if not reasons else 'REJECTED_AT_STATIC_GATE',
                             pending=['Containing-function indirect and raw-pointer entry census','Actual #DB/DRx and memory-fault/COW cases for the exact form','Per-CPU timing','386-only selector and Windows execution'],applied=False)
            if reasons:rejections.append(candidate)
            else:accepted.append(candidate);good+=1
        totals['formal_upper_half_proofs']+=len(possible);totals['known_entry_static_passes']+=good
        modules.append(dict(module=row['module'],sha256=row['sha256'],MOV_discoveries=len(inventory['MOV_candidates']),formal=len(possible),static=good))
        print(row['module'],'formal',len(possible),'known-entry',good,flush=True)
    report=dict(status='PARTIAL_RESEARCH_NOT_INTEGRATION' if limit<len(sources['PE_modules']) else 'COMPLETE_BOUNDED_MOV_RESEARCH_NOT_INTEGRATION',
                module_limit=limit,modules=modules,counts=dict(totals),candidates=accepted,rejections=rejections,
                per_operation_cpu_checks=0,ISO_changes=0,endpoint_only_approval=False,
                limits='Bounded unchanged register-only predecessors; no unconstrained guessed register liveness. All-input precondition is proved and SAT checked. Dynamic pointer/debug/COW/timing gates are not waived.')
    (dest/('priority.json' if limit<=13 else 'all.json')).write_text(json.dumps(report,indent=2)+'\n')
    print('MOV FORMAL',dict(totals),flush=True)


if __name__=='__main__':main()
