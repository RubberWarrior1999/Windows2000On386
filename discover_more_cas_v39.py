"""Broader CAS discovery: thunks, bounded reaching definitions, long loops.

This is discovery, not a patch proof. Register-indirect results that depend on
an ABI preservation assumption or loop backedge are explicitly annotated.
Dynamic name resolution is not equated with an authenticated implementation.
"""
import collections,json,re,bisect
from pathlib import Path
import direct_386_backend as d
import rewrite_blocks_386 as blocks
from capstone.x86_const import X86_OP_REG,X86_OP_IMM,X86_OP_MEM

R=d.R;O=R/'reports/cas-expanded-v39';CAS={'InterlockedCompareExchange','InterlockedCompareExchangePointer'}
RESOLVERS={'GetProcAddress','LdrGetProcedureAddress','MmGetSystemRoutineAddress'}


def scan(row,old_calls):
    raw=Path(row['source']).read_bytes();assert d.sha(raw)==row['sha256'];p=d.pefile.PE(data=raw);base=p.OPTIONAL_HEADER.ImageBase
    imports={x.address:(x.name.decode(),ds.dll.decode()) for ds in getattr(p,'DIRECTORY_ENTRY_IMPORT',[]) for x in ds.imports if x.name}
    cas_imports={k:v for k,v in imports.items() if v[0] in CAS}
    strings=[]
    for pattern,encoding in ((b'InterlockedCompareExchange\0','ascii'),('InterlockedCompareExchange\0'.encode('utf-16le'),'utf16')):
        offset=raw.find(pattern)
        while offset>=0:
            try:strings.append(dict(rva=p.get_rva_from_offset(offset),encoding=encoding))
            except Exception:pass
            offset=raw.find(pattern,offset+1)
    if not cas_imports and not (strings and any(v[0] in RESOLVERS for v in imports.values())):return None
    md=d.Cs(d.CS_ARCH_X86,d.CS_MODE_32);md.skipdata=True
    ins={};prev={};pred=collections.defaultdict(set);direct_calls=collections.defaultdict(list);roots={p.OPTIONAL_HEADER.AddressOfEntryPoint}
    roots.update(e.address for e in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if not e.forwarder)
    for sec in p.sections:
        if not sec.Characteristics&0x20000000:continue
        for at,n,op,args in md.disasm_lite(sec.get_data(),sec.VirtualAddress):
            if op=='.byte':continue
            ins[at]=(n,op,args);prev[at+n]=at
            if op=='call' and args.startswith('0x'):
                target=int(args,16);direct_calls[target].append(at);roots.add(target)
    for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]):
        for e in block.entries:
            if e.type==3:
                value=int.from_bytes(p.get_data(e.rva,4),'little')-base
                if value in ins:roots.add(value)
    for at,(n,op,args) in ins.items():
        if not op.startswith(('ret','int')) and op!='jmp' and at+n in ins:pred[at+n].add(at)
        if op.startswith(('j','loop')) and args.startswith('0x'):
            target=int(args,16)
            if target in ins:pred[target].add(at)
    decoded={};thunks={}
    def decode(at):
        if at not in decoded:decoded[at]=next(d.MD.disasm(p.get_data(at,ins[at][0]),at))
        return decoded[at]
    def thunk(at,active=None):
        if at in thunks:return thunks[at]
        active=set() if active is None else set(active)
        if at in active or len(active)>8:return None
        active.add(at);cur=at
        for _ in range(3):
            if cur not in ins:return None
            n,op,args=ins[cur];i=decode(cur)
            if op=='nop' or op=='mov' and args=='edi, edi':cur+=n;continue
            if op=='jmp' and i.operands[0].type==X86_OP_IMM:
                value=thunk(i.operands[0].imm,active);thunks[at]=value;return value
            if op=='jmp' and i.operands[0].type==X86_OP_MEM:
                value=imports.get(i.operands[0].mem.disp&0xffffffff);thunks[at]=value;return value
            if op=='mov' and len(i.operands)==2 and i.operands[0].type==X86_OP_REG and i.operands[1].type==X86_OP_MEM:
                value=imports.get(i.operands[1].mem.disp&0xffffffff);nxt=ins.get(cur+n)
                if value and nxt and nxt[1]=='jmp' and nxt[2]==i.reg_name(i.operands[0].reg):thunks[at]=value;return value
            return None
        return None
    stats=collections.Counter();evidence={}
    def reaching(at,reg,active=None,depth=0,budget=None):
        active=set() if active is None else set(active);budget=[0] if budget is None else budget;budget[0]+=1
        key=(at,reg)
        if key in active:stats['cycle_edges']+=1;return set()  # Neutral only for candidate discovery.
        if depth>192 or budget[0]>4096:stats['bounded_queries']+=1;return {None}
        if at in roots or not pred[at]:return {None}
        active.add(key);values=set()
        for source in pred[at]:
            n,op,args=ins[source];i=decode(source)
            if op=='call' and reg in ('eax','ecx','edx'):values.add(None);continue
            if op=='call':stats['callee_saved_ABI_edges']+=1
            writes={blocks.FAMILIES.get(i.reg_name(r),(i.reg_name(r),0))[0] for r in i.regs_access()[1]}
            if reg in writes:
                operands=i.operands
                if op=='mov' and len(operands)==2 and operands[0].type==X86_OP_REG and operands[0].size==4:
                    src=operands[1]
                    if src.type==X86_OP_MEM and not src.mem.base and not src.mem.index:
                        value=imports.get(src.mem.disp&0xffffffff);values.add(value);evidence[source]=(op,args)
                    elif src.type==X86_OP_REG:values.update(reaching(source,i.reg_name(src.reg),active,depth+1,budget))
                    elif src.type==X86_OP_IMM:values.add(thunk((src.imm-base)&0xffffffff));evidence[source]=(op,args)
                    else:values.add(None)
                else:values.add(None)
            else:values.update(reaching(source,reg,active,depth+1,budget))
        return values or {None}
    calls=[];unresolved=[];dynamic_refs=[]
    string_vas={base+x['rva'] for x in strings}
    for at,(n,op,args) in ins.items():
        if string_vas:
            # Only actual instruction operands, not coincidental byte matches.
            if any(hex(value) in args for value in string_vas):dynamic_refs.append(dict(rva=at,asm=op+' '+args))
        if op not in ('call','jmp'):continue
        i=decode(at);operand=i.operands[0];values=set();method=None
        if operand.type==X86_OP_MEM and not operand.mem.base and not operand.mem.index:
            value=imports.get(operand.mem.disp&0xffffffff)
            if value:values.add(value);method='direct_IAT'
        elif operand.type==X86_OP_IMM:
            value=thunk(operand.imm)
            if value:values.add(value);method='verified_tail_thunk'
        elif operand.type==X86_OP_REG:
            before=stats.copy();values=reaching(at,i.reg_name(operand.reg));method='bounded_CFG_register'
            if values=={None} or len(values)!=1:
                if op=='call':unresolved.append(dict(rva=at,asm=op+' '+args,reason='Unknown, merged, cyclic or bounded reaching definition'))
        unresolved_paths=None in values
        values.discard(None)
        targets=[v for v in values if v and v[0] in CAS]
        if targets:
            calls.append(dict(rva=at,size=n,bytes=p.get_data(at,n).hex(),asm=op+' '+args,targets=targets,method=method,
                present_in_prior_scan=at in old_calls,
                unresolved_reaching_paths_observed=unresolved_paths,
                bounded_single_target_only_not_runtime_proof=method=='bounded_CFG_register',
                patch_authority=False,scope='Discovery requires exact implementation and CFG validation before any rewrite'))
    # Longer backward edges are collected from the CFG rather than stopping at
    # the first intervening CALL. They may describe outer I/O/wait loops.
    back=[(at,int(args,16)) for at,(n,op,args) in ins.items() if op.startswith('j') and args.startswith('0x') and 0<at-int(args,16)<=4096]
    long_loops=[]
    for c in calls:
        for edge,target in back:
            if target<=c['rva']<=edge and edge-c['rva']<=1024:
                within=[root for root in roots if target<root<=edge]
                if within:continue
                body=[dict(rva=a,bytes=p.get_data(a,sz).hex(),asm=o+' '+arg) for a,(sz,o,arg) in ins.items() if target<=a<=edge]
                long_loops.append(dict(cas_rva=c['rva'],start=target,end=edge+ins[edge][0],instructions=body,
                                      calls_inside=sum(x['asm'].startswith('call ') for x in body),not_proved_retry=True))
    return dict(module=row['module'],source=row['source'],sha256=row['sha256'],calls=calls,
                unresolved_indirect_calls=unresolved,long_loops=long_loops,query_stats=dict(stats),
                dynamic_name_strings=strings,dynamic_code_references=dynamic_refs,
                dynamic_warning='A referenced API name does not authenticate the provider DLL or resolved implementation',
                exact_direct_call_graph={hex(k):list(v) for k,v in direct_calls.items() if len(v)<64})


def main():
    O.mkdir(exist_ok=False);prior=json.loads((R/'reports/interlocked-v34/audit.json').read_text());rows=[]
    for n,row in enumerate(prior['all_import_images']):
        old={c['rva'] for c in row['calls'] if c['name'] in CAS}
        result=scan(row,old)
        if result:rows.append(result)
        if (n+1)%50==0:print('Exact images checked',n+1,'CAS discovery images',len(rows),flush=True)
    found=[dict(module=r['module'],sha256=r['sha256'],**c) for r in rows for c in r['calls']]
    value=dict(status='DISCOVERY_COMPLETE_NOT_PATCH_AUTHORITY',exact_images_checked=len(prior['all_import_images']),
        analyzed_images=len(rows),calls_identified=len(found),new_sites=sum(not c['present_in_prior_scan'] for c in found),
        methods=dict(collections.Counter(c['method'] for c in found)),modules=rows,
        limits=['Bounded register reaching-definition discovery; cycle-neutral/ABI-preservation assumptions are not patch proofs',
                'Indirect transfers to unknown targets are not assigned guessed semantics','Backward edges can be outer loops, not pure CAS retries',
                'Dynamic name references require provider/implementation validation; all runtime targets cannot be exhausted statically'],
        vm_modified=False,iso_modified=False)
    (O/'discovery.json').write_text(json.dumps(value,indent=2)+'\n')
    print(json.dumps({k:value[k] for k in ('exact_images_checked','analyzed_images','calls_identified','new_sites','methods')},indent=2),flush=True)


if __name__=='__main__':main()
