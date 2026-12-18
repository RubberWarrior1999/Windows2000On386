"""Read-only local DIV/IDIV reuse discovery in rooted PE32 and NE code.

Bounded path discovery is never all-entry proof or permission to integrate.
Relocated definitions lose facts; calls, back edges and unsupported versions
are barriers. All source coordinates in output belong to the local binary.
"""
import argparse,collections,hashlib,inspect,json,struct
from pathlib import Path
from portable_arithmetic_proofs_v56 import dependency
import portable_constant_audit_v56 as pebase
import arithmetic_knownbits_v56 as k

def blocks_for(ins,roots):
    def target(i):return i.operands[0].imm if len(i.operands)==1 and i.operands[0].type==2 else None
    leaders=set(roots)
    for at,i in ins.items():
        if i.mnemonic.startswith(('j','call','loop')):
            leaders.add(at+i.size)
            if target(i) is not None:leaders.add(target(i))
    blocks={};chunk=[]
    for at,i in sorted(ins.items()):
        if chunk and (at in leaders or at!=chunk[-1].address+chunk[-1].size):blocks[chunk[0].address]=chunk;chunk=[]
        chunk.append(i)
        if i.mnemonic.startswith(('j','call','loop','ret')) or i.mnemonic in ['iret','iretd','lcall','ljmp','hlt','int','int3']:
            blocks[chunk[0].address]=chunk;chunk=[]
    if chunk:blocks[chunk[0].address]=chunk
    successors={}
    for at,chunk in blocks.items():
        i=chunk[-1];out=[]
        if not i.mnemonic.startswith('ret') and i.mnemonic not in ['iret','iretd','ljmp','hlt','int','int3']:
            if i.mnemonic.startswith(('j','loop')) and target(i) is not None:out.append(target(i))
            if i.mnemonic!='jmp':out.append(i.address+i.size)
        successors[at]=[x for x in out if x in blocks]
    return blocks,successors
def graphs(path):
    raw=Path(path).read_bytes();cs=dependency('capstone');nt=struct.unpack_from('<I',raw,60)[0] if raw[:2]==b'MZ' else 0
    if raw[nt:nt+2]==b'PE':
        source=inspect.getsource(pebase.run);source=source[:source.index('    incoming,fixed=')]
        source=source.replace('def run(path,output):','def get(path):').replace('p=pefile.PE(data=raw);',"p=pefile.PE(data=raw,fast_load=True);p.parse_data_directories(directories=[0,1,5]);")
        source+='    return p,raw,ins,blocks,successors,roots,ambiguous,unresolved\n';scope=dict(pebase.__dict__);exec(compile(source,'portable-PE-known-root-adapter','exec'),scope)
        p,data,ins,blocks,successors,roots,bad,unknown=scope['get'](path)
        fixups={e.rva+j for b in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for e in b.entries if e.type for j in range(4)}
        return [dict(format='PE32',segment=None,mode=32,ins=ins,blocks=blocks,successors=successors,roots=roots,bad=bad,unknown=unknown,fixups=fixups,
            file_offset=p.get_offset_from_rva)],raw
    if raw[nt:nt+2]!=b'NE':raise ValueError('Adapter requires PE32 or NE; compressed LE/W3/W4 needs a local loader-aware adapter')
    u=lambda off:struct.unpack_from('<H',raw,nt+off)[0];segments={};roots=collections.defaultdict(set);align=u(0x32);table=nt+u(0x22)
    if u(0x16):roots[u(0x16)].add(u(0x14))
    for n in range(u(0x1c)):
        sector,size,flags,minimum=struct.unpack_from('<4H',raw,table+8*n);size=size or 65536
        if sector and not flags&1:segments[n+1]=dict(offset=sector<<align,size=size,flags=flags,mode=32 if flags&0x2000 else 16)
    at=nt+u(4);end=at+u(6)
    while at+2<=end:
        count,typ=raw[at:at+2];at+=2
        if not count:break
        if typ==0:continue
        for n in range(count):
            if typ==255:
                flags,magic,seg,off=struct.unpack_from('<BH BH'.replace(' ',''),raw,at);at+=6
                if seg in segments:roots[seg].add(off)
            else:
                flags,off=struct.unpack_from('<BH',raw,at);at+=3
                if typ in segments:roots[typ].add(off)
    results=[]
    for seg,s in segments.items():
        data=raw[s['offset']:s['offset']+s['size']];fixups=set()
        if s['flags']&0x100:
            at=s['offset']+s['size'];count=struct.unpack_from('<H',raw,at)[0]
            for n in range(count):
                typ,flags,source,a,b=struct.unpack_from('<BBHHH',raw,at+2+8*n);width={0:1,2:2,3:4,5:2,11:6,13:4}.get(typ)
                if width is None:fixups.update(range(len(data)));continue
                seen=set()
                while source!=65535 and source not in seen and source+width<=len(data):
                    seen.add(source);fixups.update(range(source,source+width))
                    if flags&4:break
                    source=struct.unpack_from('<H',data,source)[0]
        md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32 if s['mode']==32 else cs.CS_MODE_16);md.detail=True;todo=list(roots[seg]);ins={};bad=set();owners={};unknown=[]
        while todo:
            at=todo.pop()
            if at in ins or not 0<=at<len(data):continue
            i=next(md.disasm(data[at:at+15],at,count=1),None)
            if i is None:continue
            ins[at]=i
            for byte in range(at,at+i.size):
                if byte in owners and owners[byte]!=at:bad.update([at,owners[byte]])
                owners[byte]=at
            if i.mnemonic.startswith('ret') or i.mnemonic in ['iret','iretd','ljmp','hlt','int','int3']:continue
            if i.mnemonic.startswith(('j','call','loop')):
                if len(i.operands)==1 and i.operands[0].type==2:todo.append(i.operands[0].imm)
                elif i.mnemonic=='jmp':unknown.append(at)
            if i.mnemonic!='jmp':todo.append(at+i.size)
        bs,ss=blocks_for(ins,roots[seg]);results.append(dict(format='NE',segment=seg,mode=s['mode'],ins=ins,blocks=bs,successors=ss,roots=roots[seg],bad=bad,unknown=unknown,fixups=fixups,
            file_offset=lambda at,offset=s['offset']:offset+at))
    return results,raw
def canonical(i,operand,width):
    if operand.type!=1 or operand.size*8<width:return None
    alias=k.ALIASES.get(i.reg_name(operand.reg));return k.GPRS[alias[0]] if alias and alias[1]==0 else None
def run(path,output):
    gs,raw=graphs(path);counts=collections.Counter();candidates=[];graph_reports=[]
    for graph in gs:
        ins,blocks,succ=graph['ins'],graph['blocks'],graph['successors'];original=k.transfer
        def transfer(i,state):
            if any(b in graph['fixups'] for b in range(i.address,i.address+i.size)) or i.mnemonic in ['lcall','ljmp','int']:return k.TOP
            return original(i,state)
        k.transfer=transfer
        try:incoming,fixed=k.solve_blocks(blocks,succ,graph['roots'])
        finally:k.transfer=original
        graph_reports.append(dict(format=graph['format'],segment=graph['segment'],mode=graph['mode'],rooted_instructions=len(ins),fixed_point=fixed,unknown_indirect_jumps=len(graph['unknown'])))
        if not fixed['complete']:continue
        for block,chunk in blocks.items():
            if block not in incoming:continue
            state=incoming[block];stack=[]
            for index,i in enumerate(chunk):
                relocated=any(b in graph['fixups'] for b in range(i.address,i.address+i.size));before=state
                if i.mnemonic=='push':stack.append(k.operand(i,i.operands[0],state,graph['mode']))
                elif i.mnemonic=='pop' and i.operands[0].type==1:
                    value=stack.pop() if stack else (0,0);state=k.write_reg(state,i.reg_name(i.operands[0].reg),value)
                if i.mnemonic in ['div','idiv']:
                    counts[i.mnemonic]+=1;width=i.operands[0].size*8
                    if width==8:counts['partial8_SSA_adapter_pending']+=1
                    elif i.operands[0].type!=1:counts['memory_divisor_requires_memory_proof']+=1
                    elif relocated or i.address in graph['bad']:counts['relocated_or_ambiguous_DIV_rejected']+=1
                    else:
                        mask=(1<<width)-1;pair=k.operand(i,i.operands[0],before,width);divisor=pair[0] if k.known(pair,width) else None
                        # Low-width alias versions are built only inside the
                        # preceding basic block; no repeated loop definition is equated.
                        tokens={r:('entry',block,r) for r in k.GPRS}
                        for prev in chunk[:index]:
                            operands=prev.operands;op=prev.mnemonic
                            if op=='mov' and len(operands)==2 and canonical(prev,operands[0],width):
                                dst=canonical(prev,operands[0],width);src=canonical(prev,operands[1],width)
                                tokens[dst]=tokens[src] if src else ('write',prev.address,dst)
                            elif op=='xchg' and all(canonical(prev,a,width) for a in operands):
                                a,b=[canonical(prev,a,width) for a in operands];tokens[a],tokens[b]=tokens[b],tokens[a]
                            elif op in ['cwd','cdq']:
                                # Capstone versions can conservatively list EAX as
                                # written by CDQ. Architecturally it is preserved.
                                tokens['edx']=('write',prev.address,'edx')
                            else:
                                try:written=prev.regs_access()[1]
                                except Exception:written=[]
                                for reg in written:
                                    alias=k.ALIASES.get(prev.reg_name(reg))
                                    if alias:tokens[k.GPRS[alias[0]]]=('write',prev.address,k.GPRS[alias[0]])
                        saved=[r for r in k.GPRS if r not in ['eax','edx','esp'] and tokens[r]==tokens['eax']]
                        if divisor is None:counts['dynamic_divisor_additional_SSA_required']+=1
                        elif divisor==0:counts['zero_divisor_no_successful_relation']+=1
                        elif not saved:counts['saved_dividend_unavailable']+=1
                        else:
                            counts['eligible_success_contracts']+=1
                            # Form is q coefficient, r coefficient, constant; all modular.
                            forms={r:None for r in k.GPRS};forms['eax']=(1,0,0);forms['edx']=(0,1,0)
                            for r in k.GPRS:
                                if r in ['eax','edx']:continue
                                pair=k.read_reg(before,r)
                                if k.known(pair,width):forms[r]=(0,0,pair[0]&mask)
                            for r in saved:forms[r]=(divisor&mask,1,0)
                            pending=[(i.address+i.size,forms,0,[])];seen=set()
                            def add(a,b):return tuple((x+y)&mask for x,y in zip(a,b)) if a is not None and b is not None else None
                            def mul(a,c):return tuple(x*c&mask for x in a) if a is not None else None
                            while pending:
                                pc,values,depth,trace=pending.pop()
                                key=(pc,tuple(values[r] for r in k.GPRS))
                                if key in seen or pc not in ins or depth>=16 or len(seen)>=1000:continue
                                seen.add(key);j=ins[pc];op=j.mnemonic;a=j.operands;out=dict(values)
                                if j.address in graph['bad'] or any(b in graph['fixups'] for b in range(pc,pc+j.size)):continue
                                if op.startswith(('call','ret')) or op in ['lcall','ljmp','int','iret','iretd','div','idiv']:continue
                                dst=canonical(j,a[0],width) if a else None
                                def value(o):return (0,0,o.imm&mask) if o.type==2 else values.get(canonical(j,o,width))
                                result=None
                                if op=='mov' and dst:result=value(a[1])
                                elif op=='lea' and dst and j.addr_size*8>=width:
                                    m=a[1].mem;result=(0,0,m.disp&mask)
                                    if m.base:
                                        alias=k.ALIASES.get(j.reg_name(m.base));result=add(result,values.get(k.GPRS[alias[0]]) if alias else None)
                                    if m.index:
                                        alias=k.ALIASES.get(j.reg_name(m.index));result=add(result,mul(values.get(k.GPRS[alias[0]]) if alias else None,m.scale))
                                elif op=='xchg' and len(a)==2 and all(canonical(j,o,width) for o in a):
                                    x,y=[canonical(j,o,width) for o in a];out[x],out[y]=values[y],values[x]
                                elif op=='xor' and dst and len(a)==2 and canonical(j,a[1],width)==dst:result=(0,0,0)
                                elif op in ['add','sub'] and dst:result=add(values[dst],mul(value(a[1]),-1 if op=='sub' else 1))
                                elif op=='neg' and dst:result=mul(values[dst],-1)
                                elif op in ['shl','sal'] and dst and a[1].type==2:result=mul(values[dst],1<<(a[1].imm&31))
                                elif op=='imul' and len(a)>=2 and dst:
                                    x=value(a[-2]) if len(a)==3 else values[dst];y=value(a[-1])
                                    if y is not None and y[:2]==(0,0):result=mul(x,y[2])
                                    elif x is not None and x[:2]==(0,0):result=mul(y,x[2])
                                if op in ['mul','imul'] and len(a)==1 and values['eax']==(1,0,0) and value(a[0])==(0,0,divisor&mask):
                                    candidates.append(dict(division_offset=i.address,division=i.mnemonic,divisor=k.signed(divisor,width) if i.mnemonic=='idiv' else divisor,
                                        width=width,segment=graph['segment'],rva_or_segment_offset=pc,file_offset=graph['file_offset'](pc),bytes=bytes(j.bytes).hex(),
                                        assembly=op+' '+j.op_str,family='double_width_product_by_divisor',saved_dividend_registers=saved,
                                        high_half_and_signedness_proof_required=True,extension_matches_division=(op=='imul')==(i.mnemonic=='idiv'),
                                        path=[*trace,pc],all_paths_preconditions_proved=False,entry_closure=False,
                                        available_dividend_low=[r for r,v in values.items() if v==(divisor&mask,1,0)],
                                        available_remainder=[r for r,v in values.items() if v==(0,1,0)],
                                        admission='DISCOVERY_ONLY_NO_INTEGRATION_PERMISSION'))
                                if dst and op not in ['cmp','test','xchg']:
                                    try:written=[j.reg_name(r) for r in j.regs_access()[1]]
                                    except Exception:written=[]
                                    if any(k.ALIASES.get(r,(None,))[0]==k.INDEX[dst] for r in written):out[dst]=result
                                try:written_families={k.GPRS[k.ALIASES[j.reg_name(r)][0]] for r in j.regs_access()[1] if j.reg_name(r) in k.ALIASES}
                                except Exception:written_families=set(k.GPRS)
                                if op in ['cwd','cdq']:written_families={'edx'}
                                modeled={dst} if dst else set()
                                if op=='xchg' and len(a)==2 and all(canonical(j,o,width) for o in a):modeled={canonical(j,o,width) for o in a}
                                for reg in written_families-modeled:out[reg]=None
                                labels={(divisor&mask,0,0):'product_by_divisor',((-divisor)&mask,0,0):'product_by_negative_divisor',
                                    (divisor&mask,1,0):'redundant_dividend_reconstruction',(0,1,0):'repeated_remainder'}
                                if dst and result in labels and result!=values.get(dst) and op not in ['mov','xchg']:
                                    alternatives=[r for r,v in out.items() if r!=dst and v==result]
                                    candidates.append(dict(division_offset=i.address,division=i.mnemonic,divisor=k.signed(divisor,width) if i.mnemonic=='idiv' else divisor,
                                        width=width,segment=graph['segment'],rva_or_segment_offset=pc,file_offset=graph['file_offset'](pc),bytes=bytes(j.bytes).hex(),
                                        assembly=op+' '+j.op_str,family=labels[result],saved_dividend_registers=saved,reusable_result_registers=alternatives,
                                        available_dividend_low=[r for r,v in values.items() if v==(divisor&mask,1,0)],
                                        available_remainder=[r for r,v in values.items() if v==(0,1,0)],
                                        path=[*trace,pc],all_paths_preconditions_proved=False,entry_closure=False,
                                        required='Full local SSA/CFG dominance, register versions, all flags, memory faults/retry, exact-size emission and CPU measurements',
                                        admission='DISCOVERY_ONLY_NO_INTEGRATION_PERMISSION'))
                                if op.startswith(('j','loop')) and len(a)==1 and a[0].type==2 and a[0].imm>pc:pending.append((a[0].imm,out,depth+1,trace+[pc]))
                                if op!='jmp':pending.append((pc+j.size,out,depth+1,trace+[pc]))
                if i.mnemonic!='pop':state=transfer(i,state)
                if relocated:state=k.TOP;stack=[]
                if i.mnemonic.startswith(('call','ret')) or i.mnemonic in ['lcall','ljmp'] or i.mnemonic.startswith('stos') or i.operands and i.operands[0].type==3 and i.mnemonic not in ['cmp','test','lea']:stack=[]
    unique={(r['segment'],r['division_offset'],r['rva_or_segment_offset'],r['family']):r for r in candidates}
    result=dict(status='PASS_READ_ONLY_BOUNDED_DISCOVERY',binary=str(Path(path).resolve()),sha256=hashlib.sha256(raw).hexdigest(),graphs=graph_reports,
        engine_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        counts=dict(counts),candidates=list(unique.values()),bounds=dict(post_division_instructions=16,states_per_division=1000,back_edges_not_followed=True),
        relocations_and_NE_loader_fixups_invalidate_facts=True,all_entries_closed=False,global_search_complete=False,
        offsets_and_costs_imported=False,production_approved=0,diagnostic_exception_imported=False,ISO_changes=0)
    output=Path(output);output.parent.mkdir(parents=True,exist_ok=True);output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print('PORTABLE DIV REUSE AUDIT',counts['div']+counts['idiv'],'divisions;',len(unique),'local discoveries;0 integration approvals',flush=True);return result
if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('binary',type=Path);parser.add_argument('--output',type=Path,required=True);args=parser.parse_args();run(args.binary,args.output)
