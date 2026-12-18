"""Rooted recursive decoding and forward fixed-point import propagation for 40 calls.

Unlike v39 discovery, data in executable sections does not create predecessor
edges. Results describe recovered ordinary control flow; indirect jumps, SEH
entry, dynamic mutation and callee nonvolatile-ABI assumptions are explicit.
"""
import json,collections,re
from pathlib import Path
import direct_386_backend as d
import rewrite_blocks_386 as b
from capstone.x86_const import X86_OP_REG,X86_OP_IMM,X86_OP_MEM

R=d.R;O=R/'reports/indirect-cas-v40';REGS=tuple(d.SAVED);UNKNOWN=('unknown',)


def graph(p,root):
    instructions={};edges={};pending=[root];unknown=[];occupied={};bad=[]
    def executable(at):
        s=p.get_section_by_rva(at)
        return s is not None and bool(s.Characteristics&0x20000000)
    while pending and len(instructions)<12000:
        at=pending.pop()
        if at in instructions:continue
        if not executable(at) or abs(at-root)>0x10000:unknown.append((at,'outside bounded executable CFG'));continue
        i=next(d.MD.disasm(p.get_data(at,15),at),None)
        if not i:unknown.append((at,'decode failure'));continue
        if any(q in occupied and occupied[q]!=at for q in range(at,at+i.size)):
            bad.append(at);continue
        for q in range(at,at+i.size):occupied[q]=at
        instructions[at]=i;nexts=[];op=i.mnemonic
        if op in ('ret','retf','iret','iretd','int3','ud2','hlt') or op.startswith('int '):pass
        elif op=='jmp':
            if i.operands[0].type==X86_OP_IMM:nexts.append(i.operands[0].imm&0xffffffff)
            else:unknown.append((at,'indirect jump'))
        elif op.startswith(('j','loop')):
            nexts.append(at+i.size)
            if i.operands and i.operands[0].type==X86_OP_IMM:nexts.append(i.operands[0].imm&0xffffffff)
            else:unknown.append((at,'unknown conditional target'))
        else:nexts.append(at+i.size)
        edges[at]=nexts;pending.extend(nexts)
    if pending:unknown.append((root,'instruction budget exceeded'))
    return instructions,edges,unknown,bad


def propagate(p,root,instructions,edges):
    imports={x.address:('import',ds.dll.decode().lower(),x.name.decode())
        for ds in getattr(p,'DIRECTORY_ENTRY_IMPORT',[]) for x in ds.imports if x.name}
    init={r:frozenset([UNKNOWN]) for r in REGS};states={root:init};queue=collections.deque([root]);definitions={};count=0
    def family(i,reg):return b.FAMILIES.get(i.reg_name(reg),(i.reg_name(reg),0))[0]
    while queue and count<200000:
        at=queue.popleft();count+=1
        if at not in instructions:continue
        i=instructions[at];state=states[at];out=dict(state);op=i.mnemonic;args=i.operands
        for reg in i.regs_access()[1]:
            name=family(i,reg)
            if name in out:out[name]=frozenset([UNKNOWN])
        if op=='call':
            for reg in ('eax','ecx','edx','esp'):out[reg]=frozenset([UNKNOWN])
        elif op=='mov' and len(args)==2 and args[0].type==X86_OP_REG and args[0].size==4:
            name=family(i,args[0].reg);src=args[1];value=UNKNOWN
            if src.type==X86_OP_MEM and not src.mem.base and not src.mem.index:
                value=imports.get(src.mem.disp&0xffffffff,UNKNOWN)
                if value!=UNKNOWN:definitions[at]=dict(rva=at,iat_va=src.mem.disp&0xffffffff,iat_rva=(src.mem.disp-p.OPTIONAL_HEADER.ImageBase)&0xffffffff,
                    value=value,bytes=i.bytes.hex(),asm=op+' '+i.op_str)
                out[name]=frozenset([value])
            elif src.type==X86_OP_REG:out[name]=state.get(family(i,src.reg),frozenset([UNKNOWN]))
            elif src.type==X86_OP_IMM:out[name]=frozenset([('constant',src.imm&0xffffffff)])
        elif op=='xor' and len(args)==2 and args[0].type==args[1].type==X86_OP_REG and args[0].reg==args[1].reg and args[0].size==4:
            out[family(i,args[0].reg)]=frozenset([('constant',0)])
        for dest in edges[at]:
            if dest not in instructions:continue
            prior=states.get(dest)
            merged=out if prior is None else {reg:prior[reg]|out[reg] for reg in REGS}
            if prior!=merged:states[dest]=merged;queue.append(dest)
    return states,definitions,count>=200000


def main():
    O.mkdir(exist_ok=True)
    old=json.loads((R/'reports/cas-expanded-v39/review.json').read_text())
    catalog=json.loads((R/'reports/cas-expanded-v39/discovery.json').read_text());rows=[]
    bymodule=collections.defaultdict(list)
    for c in old['additional_calls']:bymodule[c['module']].append(c)
    for module,calls in bymodule.items():
        source=Path(calls[0]['source']);raw=source.read_bytes();assert d.sha(raw)==calls[0]['sha256'];p=d.pefile.PE(data=raw)
        roots=collections.defaultdict(set)
        roots[p.OPTIONAL_HEADER.AddressOfEntryPoint].add('PE entry')
        for e in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]):
            if not e.forwarder:roots[e.address].add('export')
        original=next(r for r in catalog['modules'] if r['module']==module)
        for target in original['exact_direct_call_graph']:roots[int(target,16)].add('direct CALL target from discovery')
        for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]):
            for entry in block.entries:
                if entry.type!=3:continue
                target=int.from_bytes(p.get_data(entry.rva,4),'little')-p.OPTIONAL_HEADER.ImageBase
                section=p.get_section_by_rva(target)
                if section is not None and section.Characteristics&0x20000000:
                    roots[target].add('relocated executable pointer (may be data, validate CFG)')
        for section in p.sections:
            if not section.Characteristics&0x20000000:continue
            data=section.get_data()
            for hit in re.finditer(b'\x55\x8b\xec',data):roots[section.VirtualAddress+hit.start()].add('frame prologue bytes')
        cache={}
        for c in calls:
            alias=c['asm'].split()[1];attempts=[];selected=None
            possible=sorted((at for at in roots if 0<=c['rva']-at<=0x8000),reverse=True)
            # Prefer an actual frame prologue and then explicitly called FPO
            # roots; never seed every linear-disassembly branch predecessor.
            possible=sorted(possible,key=lambda at:c['rva']-at)[:80]
            for root in possible:
                if root not in cache:
                    ins,edges,unknown,bad=graph(p,root)
                    states,defs,bounded=propagate(p,root,ins,edges)
                    cache[root]=(ins,edges,unknown,bad,states,defs,bounded)
                ins,edges,unknown,bad,states,defs,bounded=cache[root]
                if c['rva'] not in states:continue
                if ins[c['rva']].bytes.hex()!=c['bytes']:continue
                values=states[c['rva']][alias];is_cas=bool(values) and all(v[0]=='import' and v[2] in ('InterlockedCompareExchange','InterlockedCompareExchangePointer') for v in values)
                record=dict(root_rva=root,root_evidence=sorted(roots[root]),reachable_instructions=len(ins),alias_values=sorted(values),
                    unmodeled_edges=unknown,overlapping_decodes=bad,fixed_point_bounded=bounded,
                    target_is_single_CAS_import=len(values)==1 and is_cas,
                    import_definitions=sorted(defs.values(),key=lambda x:x['rva']))
                attempts.append(record)
                if selected is None:selected=(record,ins,edges)
                if record['target_is_single_CAS_import'] and not bad and not bounded:
                    selected=(record,ins,edges);break
            if selected:
                chosen,ins,edges=selected
                # All exact instructions/edges permit a second reviewer to
                # check the recovered function and its path predicates.
                context=[dict(rva=at,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str,successors=edges[at]) for at,i in sorted(ins.items())]
            else:chosen=None;context=[]
            rows.append(dict(module=module,source=str(source),sha256=c['sha256'],rva=c['rva'],asm=c['asm'],bytes=c['bytes'],
                v39_ambiguous=c['unresolved_reaching_paths_observed'],analysis=chosen,alternate_reachable_roots=attempts,
                recovered_function=context,patch_authority=False,
                assumptions=['Ordinary entry through the recorded root; no unmodeled SEH entry or self-modifying IAT',
                    'Windows x86 callees preserve EBX/ESI/EDI/EBP; direct and imported calls use that ABI',
                    'Indirect jumps and bounded/overlapping decoding remain explicit, not assumed solved']))
        print(module,len(calls),'reviewed',flush=True)
    counts=collections.Counter('single_CAS_import_in_recovered_CFG' if r['analysis'] and r['analysis']['target_is_single_CAS_import'] else 'unresolved' for r in rows)
    report=dict(status='TARGETS_REVIEWED_NOT_PATCH_AUTHORITY',sites=len(rows),source_images=len(bymodule),by_target_resolution=dict(counts),sites_reviewed=rows,
        scope='Only the forty additional v39 candidates; recursive function decoding and forward fixed point, no new full-media scan',
        vm_modified=False,iso_modified=False)
    (O/'targets.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(counts)),flush=True)


if __name__=='__main__':main()
