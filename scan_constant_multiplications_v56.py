"""Every rooted MUL/IMUL in the frozen PE corpus, no window quota.

Conservative CFG fixed point discovers constants; SMT proves candidate slices.
Unknown indirect entries and real integration remain separate obligations.
"""
import collections,inspect,json,time
from pathlib import Path
import constant_fold_v56 as f
import arithmetic_knownbits_v56 as k
from inspect_constant_sites_v56 import rooted_index,direct
R=f.R;O=f.O
PURE={'lea','mov','movzx','movsx','add','sub','inc','dec','neg','imul','mul','shl','sal','shr','sar','shld','shrd','rol','ror','and','or','xor','not','cmp','test','nop'}
TERMINALS={'ret','retf','iretd','iret','int3','ud2','hlt','int','into','sysenter','sysexit'}

def blocks_from_instructions(instructions,roots):
    leaders=set(roots)
    for at,i in instructions.items():
        if i.mnemonic.startswith(('j','call','loop')):
            target=direct(i.mnemonic,i.op_str)
            if target is not None:leaders.add(target)
            leaders.add(at+i.size)
            if i.mnemonic.startswith('call') and target is not None:roots.add(target)
    blocks={};chunk=[]
    for at,i in sorted(instructions.items()):
        if chunk and (at!=chunk[-1].address+chunk[-1].size or at in leaders):blocks[chunk[0].address]=chunk;chunk=[]
        chunk.append(i)
        if i.mnemonic in TERMINALS or i.mnemonic.startswith(('j','call','loop')):blocks[chunk[0].address]=chunk;chunk=[]
    if chunk:blocks[chunk[0].address]=chunk
    successors={}
    for at,chunk in blocks.items():
        last=chunk[-1];op=last.mnemonic;target=direct(op,last.op_str);following=last.address+last.size;dest=[]
        if op not in TERMINALS:
            if op.startswith(('j','loop')) and target is not None:dest.append(target)
            if op!='jmp':dest.append(following)
        successors[at]=[x for x in dest if x in blocks]
    return blocks,successors,{r for r in roots if r in blocks}

def fold_bytes(i,multiply):
    width=multiply['width'];value=multiply['product'];mask=(1<<width)-1
    if multiply['implicit']:
        if width==8:return f.d.asm('mov ax,'+str(value),0)
        lo,hi=('ax','dx') if width==16 else ('eax','edx')
        return f.d.asm('mov '+lo+','+str(value&mask)+';mov '+hi+','+str(value>>width),0)
    return f.d.asm('mov '+i.reg_name(i.operands[0].reg)+','+str(value&mask),0)

def analyze(p,source):
    graph,bad,metadata,unknown,targets,relocs=rooted_index(p,source['sha256'])
    roots={p.OPTIONAL_HEADER.AddressOfEntryPoint}|f.s.v.parent_entries().get(source['sha256'],set())
    roots.update(e.address for e in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if not e.forwarder)
    # Address-taken decoded locations are independent unknown-entry roots.
    for rva in relocs:
        value=int.from_bytes(p.get_data(rva,4),'little')-p.OPTIONAL_HEADER.ImageBase
        if value in graph:roots.add(value)
    instructions={at:next(f.d.MD.disasm(p.get_data(at,n),at)) for at,(n,op,args) in graph.items()}
    blocks,successors,roots=blocks_from_instructions(instructions,roots)
    states,convergence=k.solve_blocks(blocks,successors,roots)
    counts=collections.Counter(i.mnemonic for i in instructions.values() if i.mnemonic in ['mul','imul']);candidates=[];reasons=collections.Counter()
    for at,chunk in blocks.items():
        if at not in states:continue
        state=states[at]
        for pos,i in enumerate(chunk):
            product=k.multiplication(i,state)
            if product:
                if not product['resolved']:reasons[product['reason']]+=1
                else:
                    row=dict(module=source['module'],source=source['path'],source_sha256=source['sha256'],rva=i.address,
                        file_offset=p.get_offset_from_rva(i.address),instruction=i.mnemonic+' '+i.op_str,original_instruction=bytes(i.bytes).hex(),
                        block_rva=at,known_bits_before={reg:dict(value=hex(v),mask=hex(mask)) for reg,(v,mask) in zip(k.GPRS,state)},
                        multiplication=product,known_CFG_fixed_point=convergence['complete'],
                        unknown_indirect_jump_count=len(unknown),all_indirect_entries_closed=False,production_approved=False)
                    suffix=[]
                    for nxt in chunk[pos+1:pos+10]:
                        if nxt.mnemonic not in PURE or nxt.mnemonic!='lea' and any(o.type==3 for o in nxt.operands):break
                        suffix.append(nxt)
                        if nxt.mnemonic=='cmp':break
                    if not suffix or suffix[-1].mnemonic!='cmp':row['admission']='FLAGS_OR_CONTINUATION_PROOF_REQUIRED'
                    elif any(pc in bad for pc in [i.address]+[x.address for x in suffix]):row['admission']='AMBIGUOUS_CODE'
                    else:
                        original=bytes(i.bytes)+b''.join(bytes(x.bytes) for x in suffix);alternative=fold_bytes(i,product)+b''.join(bytes(x.bytes) for x in suffix)
                        condition=f.z.And(*[(f.z.BitVec(reg,32)&f.z.BitVecVal(mask,32))==f.z.BitVecVal(value&mask,32) for reg,(value,mask) in zip(k.GPRS,state) if mask])
                        end=suffix[-1].address+suffix[-1].size
                        if any(i.address<=x<end for x in relocs):row['admission']='LOADER_RELOCATION_IN_SLICE'
                        else:
                            f.s.PROOF_CONTEXT=dict(module=source['module'],source_sha256=source['sha256'],rva=i.address,knownbits_CFG=True)
                            proof=f.prove(original,alternative,'corpus-'+source['sha256'][:16]+'-'+hex(i.address),condition)
                            row.update(original_slice=original.hex(),folded_slice=alternative.hex(),proof=proof,
                                admitted_scope='Conditional on the recorded known-root CFG facts; unclosed indirect entries are not assumed absent',
                                admission='SMT_PROVED_KNOWN_CFG_ONLY' if proof.get('proved') else 'SOLVER_OR_MODEL_REJECTED')
                    candidates.append(row)
            state=k.transfer(i,state)
    return dict(module=source['module'],source=source['path'],sha256=source['sha256'],rooted_instructions=len(graph),basic_blocks=len(blocks),
        MUL_IMUL=dict(counts),constant_candidates=candidates,unresolved_reasons=dict(reasons),fixed_point=convergence,
        unknown_indirect_jumps=len(unknown),extra_payload_section_excluded='Existing .386 payloads require their own callable-entry manifests; they are not claimed scanned here',
        production_approved=0)

def main():
    (O/'modules').mkdir(exist_ok=True)
    all_sources=json.loads((R/'reports/operand-prefix-v48/sources.json').read_text())['PE_modules']
    sources=list({r['sha256']:r for r in all_sources}.values())
    # Freeze parent-entry decoding once, rather than rereading the historical
    # multi-megabyte manifests in every module.
    parents=f.s.v.parent_entries();f.s.v.parent_entries=lambda:parents
    modules=[];begin=time.monotonic();fingerprint=f.d.sha(Path(__file__).read_bytes()+Path(k.__file__).read_bytes())
    compatibility=json.loads((O/'IO-cache-compatibility.json').read_text()) if (O/'IO-cache-compatibility.json').exists() else {}
    semantics=f.d.sha(''.join(inspect.getsource(x) for x in [analyze,blocks_from_instructions,fold_bytes,rooted_index]).encode()+Path(k.__file__).read_bytes())
    for n,source in enumerate(sources):
        path=O/'modules'/(source['sha256']+'.json')
        previous=json.loads(path.read_text()) if path.exists() else None
        compatible=previous and compatibility.get('semantic_sha256')==semantics and compatibility.get('previous_engine')==previous.get('engine_sha256') and compatibility.get('cached_reports',{}).get(path.name)==f.s.v.sha_file(path)
        if previous and (previous.get('engine_sha256')==fingerprint or compatible):result=previous
        else:
            try:
                raw=Path(source['path']).read_bytes();assert f.d.sha(raw)==source['sha256']
                p=f.d.pefile.PE(data=raw,fast_load=True);p.parse_data_directories(directories=[0,1,5])
                result=analyze(p,source)
            except OSError as exc:result=dict(module=source['module'],source=source['path'],sha256=source['sha256'],status='SOURCE_UNREADABLE',reason=str(exc),constant_candidates=[],production_approved=0)
            except (ValueError,KeyError,IndexError,f.z.Z3Exception) as exc:result=dict(module=source['module'],source=source['path'],sha256=source['sha256'],status='MODEL_REJECTED',reason=str(exc),constant_candidates=[],production_approved=0)
            result['engine_sha256']=fingerprint;f.s.v.dump(path,result)
        modules.append(result)
        if n<13 or (n+1)%100==0:
            print('CONST CORPUS',n+1,'/',len(sources),source['module'],'constants',sum(len(x['constant_candidates']) for x in modules),'elapsed',round(time.monotonic()-begin),flush=True)
            f.s.v.dump(O/'corpus-progress.json',dict(completed=n+1,total=len(sources),elapsed_seconds=time.monotonic()-begin))
    constants=[r for m in modules for r in m['constant_candidates']]
    f.s.v.dump(O/'corpus.json',dict(status='COMPLETED_ALL_SOURCE_DISPOSITIONS_NOT_INTEGRATION',modules=modules,constant_candidates=constants,
        source_exclusions=[dict(module=m['module'],sha256=m['sha256'],status=m['status'],reason=m['reason']) for m in modules if m.get('status') in ['SOURCE_UNREADABLE','MODEL_REJECTED']],
        module_count=len(modules),all_MUL_IMUL_in_rooted_graphs_considered=True,
        MUL_IMUL_totals=dict(sum((collections.Counter(m.get('MUL_IMUL',{})) for m in modules),collections.Counter())),
        known_CFG_constant_multiplications=len(constants),formally_proved_slices=sum(r.get('proof',{}).get('proved',False) for r in constants),
        unresolved_entry_memory_flags_exception_atomicity_and_CPU_gates_not_waived=True,linear_matches_not_code_authority=True,
        budgets=dict(fixed_point_updates_per_module=400000,solver_ms=1500,continuation_instructions=9,no_window_count_quota=True),
        elapsed_seconds=time.monotonic()-begin,production_approved=0,ISO_changes=0))
    print('CONST CORPUS COMPLETE',len(modules),len(constants),flush=True)

if __name__=='__main__':main()
