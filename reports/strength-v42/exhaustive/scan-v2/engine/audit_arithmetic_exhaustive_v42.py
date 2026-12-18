"""Rooted-code arithmetic investigation of exact current Windows 2000 media.

No PE/ISO/VM writes. All approved records remain laboratory patch plans until
selection, loader interactions and a Windows boot are separately validated.
Unknown indirect destinations, debug intermediate contexts and search bounds
are explicit; byte hits in data never authorize a replacement.
"""
import json,collections,struct,functools,time,gzip,bisect
from pathlib import Path
import direct_386_backend as d
import rewrite_blocks_386 as b
import synthesize_arithmetic_v42 as synth
from audit_strength_v42 import flag_proof,forbidden_windows
from capstone.x86_const import *
R=d.R;O=R/'reports/strength-v42/exhaustive';RUN=O/'scan-v2'
REGS={'eax':32,'ebx':32,'ecx':32,'edx':32,'esi':32,'edi':32,'ebp':32,'esp':32,
      'ax':16,'bx':16,'cx':16,'dx':16,'si':16,'di':16,'bp':16,'sp':16,
      'al':8,'ah':8,'bl':8,'bh':8,'cl':8,'ch':8,'dl':8,'dh':8}
PRIORITY=('win32k.sys','vga.dll','vga.sys','videoprt.sys','gdi32.dll','user32.dll','ntdll.dll','ntoskrnl.exe','ntkrnlmp.exe','msvcrt.dll')

def rooted(p):
    """Decode from ordinary roots, adding direct calls and fallback decodes.

    Lightweight linear decoding is merely a cache, never a source of roots.
    """
    md=d.Cs(d.CS_ARCH_X86,d.CS_MODE_32);md.skipdata=True
    cut=min((s.VirtualAddress for s in p.sections if s.Name.startswith(b'.386')),default=p.OPTIONAL_HEADER.SizeOfImage)
    executable=[(s.VirtualAddress,min(cut,s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData))) for s in p.sections if s.Characteristics&0x20000000 and s.VirtualAddress<cut]
    fw={at:(n,op,args) for s in p.sections if s.Characteristics&0x20000000 and s.VirtualAddress<cut for at,n,op,args in md.disasm_lite(s.get_data()[:max(0,cut-s.VirtualAddress)],s.VirtualAddress) if op!='.byte'}
    roots={p.OPTIONAL_HEADER.AddressOfEntryPoint}
    roots.update(e.address for e in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if not e.forwarder)
    reloc={e.rva for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for e in block.entries if e.type==3}
    fixed=set(roots)
    for at in reloc:
        target=int.from_bytes(p.get_data(at,4),'little')-p.OPTIONAL_HEADER.ImageBase
        if any(lo<=target<hi for lo,hi in executable):
            fixed.add(target)
            # A jump-table case is an incoming edge even without a function
            # prologue. Omitting it can falsely prove a constant at a join.
            # Give every relocated executable pointer an unknown entry state.
            roots.add(target)
    edges={};pred=collections.defaultdict(set);todo=list(roots);unknown=[];byte_owner={};bad=set();direct_targets=set()
    while todo:
        at=todo.pop()
        if at in edges:continue
        if not any(lo<=at<hi for lo,hi in executable):continue
        row=fw.get(at)
        if row is None:
            ins=next(md.disasm_lite(p.get_data(at,15),at),None)
            if not ins or ins[2]=='.byte':unknown.append((at,'decode failure'));continue
            _,n,op,args=ins;fw[at]=(n,op,args);row=fw[at]
        n,op,args=row
        for pos in range(at,at+n):
            if pos in byte_owner and byte_owner[pos]!=at:bad.update((at,byte_owner[pos]))
            byte_owner[pos]=at
        nexts=[];target=None
        if args.startswith('0x'):
            try:target=int(args,16)
            except ValueError:pass
        if op in ('ret','retf','iret','iretd','int3','ud2','hlt'):pass
        elif op=='jmp':
            if target is not None:nexts=[target];direct_targets.add(target)
            else:unknown.append((at,'indirect jump'))
        elif op.startswith(('j','loop')):
            nexts=[at+n]
            if target is not None:nexts.append(target);direct_targets.add(target)
        elif op=='call':
            nexts=[at+n]
            if target is not None:todo.append(target);roots.add(target);direct_targets.add(target)
            else:unknown.append((at,'indirect call; no constants propagated across calls'))
        elif op in ('int','into','sysenter','sysexit'):unknown.append((at,'special control boundary'))
        else:nexts=[at+n]
        edges[at]=nexts
        for nxt in nexts:pred[nxt].add(at);todo.append(nxt)
    # Unrecovered ordinary CALLs are not proof of code, but their byte targets
    # veto propagation of pre-entry constants at a possibly shared entry.
    barriers={int(args,16) for n,op,args in fw.values() if op=='call' and args.startswith('0x')}
    return fw,edges,pred,roots|fixed|barriers,fixed|direct_targets,reloc,bad,unknown,cut

class Constants:
    def __init__(self,p,fw,edges,pred,roots,reloc):self.p=p;self.fw=fw;self.edges=edges;self.pred=pred;self.roots=roots;self.reloc=sorted(reloc)
    @functools.lru_cache(maxsize=4096)
    def ins(self,at):return next(d.MD.disasm(self.p.get_data(at,self.fw[at][0]),at))
    def query(self,at,reg):
        self.remaining=240
        return self.before(at,reg)
    def before(self,at,reg,budget=28,seen=frozenset()):
        self.remaining-=1
        if self.remaining<0:return None
        if reg not in REGS or budget<=0 or (at,reg) in seen or at in self.roots:return None
        preds=self.pred.get(at,())
        if not preds or len(preds)>12:return None
        results=[];guards={}
        for previous in preds:
            answer=self.after(previous,reg,budget-1,seen|{(at,reg)})
            if answer is None:return None
            value,evidence=answer;results.append(value);guards.update(evidence)
        if len(set(results))!=1:return None
        return results[0],guards
    def after(self,at,reg,budget,seen):
        i=self.ins(at);op=i.mnemonic;args=i.operands;family,shift=b.FAMILIES[reg];bits=REGS[reg]
        if op=='call':return None
        try:writes={b.FAMILIES.get(i.reg_name(r),(i.reg_name(r),0))[0] for r in i.regs_access()[1]}
        except Exception:return None
        overlaps=self.reloc[bisect.bisect_right(self.reloc,at-4):bisect.bisect_left(self.reloc,at+i.size)]
        evidence={at:dict(rva=at,bytes=i.bytes.hex(),asm=op+' '+i.op_str,relocations=overlaps)}
        def before(name):
            answer=self.before(at,name,budget,seen)
            if answer is None:return None
            value,guards=answer;evidence.update(guards);return value
        if family not in writes:
            value=before(reg)
            return None if value is None else (value,evidence)
        if overlaps:return None  # Relocated pointer values are not fixed constants.
        if not args or args[0].type!=X86_OP_REG:return None
        dest=i.reg_name(args[0].reg)
        if dest not in REGS:return None
        df,ds=b.FAMILIES[dest];dbits=REGS[dest]
        if df!=family:return None
        if ds+dbits<=shift or shift+bits<=ds:
            value=before(reg);return None if value is None else (value,evidence)
        if not(ds<=shift and ds+dbits>=shift+bits):return None
        def operand(a):
            if a.type==X86_OP_IMM:return a.imm
            if a.type==X86_OP_REG:return before(i.reg_name(a.reg))
            return None
        value=None
        if op=='mov':value=operand(args[1])
        elif op in ('xor','sub') and len(args)==2 and args[1].type==X86_OP_REG and args[0].reg==args[1].reg:value=0
        elif op=='and' and args[1].type==X86_OP_IMM and args[1].imm==0:value=0
        elif op=='lea':
            m=args[1].mem;v=before(i.reg_name(m.base)) if m.base else 0;w=before(i.reg_name(m.index)) if m.index else 0
            if v is not None and w is not None:value=v+w*m.scale+m.disp
        elif op in ('movzx','movsx') and args[1].type==X86_OP_REG:
            value=operand(args[1])
            if value is not None and op=='movsx':value=synth.signed(value,args[1].size*8)
        elif op in ('inc','dec','neg','not'):
            v=before(dest)
            if v is not None:value={'inc':lambda:v+1,'dec':lambda:v-1,'neg':lambda:-v,'not':lambda:~v}[op]()
        elif op in ('add','sub','and','or','xor','shl','sal','shr','sar','imul'):
            v=operand(args[1]) if op=='imul' and len(args)==3 else before(dest)
            w=operand(args[-1])
            if v is not None and w is not None:
                funcs={'add':lambda:v+w,'sub':lambda:v-w,'and':lambda:v&w,'or':lambda:v|w,'xor':lambda:v^w,'shl':lambda:v<<(w&31),'sal':lambda:v<<(w&31),
                    'shr':lambda:(v&((1<<dbits)-1))>>(w&31),'sar':lambda:synth.signed(v,dbits)>>(w&31),'imul':lambda:v*w}
                value=funcs[op]()
        if value is None:return None
        return ((value&((1<<dbits)-1))>>(shift-ds))&((1<<bits)-1),evidence

def analyze(row):
    raw=Path(row['path']).read_bytes();assert d.sha(raw)==row['sha256'];p=d.pefile.PE(data=raw,fast_load=True);p.parse_data_directories(directories=[0,1,5,10])
    fw,edges,pred,roots,targets,reloc,bad,unknown,cut=rooted(p);facts=Constants(p,fw,edges,pred,roots,reloc);candidates=[]
    forbidden=forbidden_windows(row['module']) if row['module'] in PRIORITY else []
    for at in sorted(edges):
        n,op,args=fw[at]
        if op not in ('imul','mul'):continue
        i=facts.ins(at);a=i.operands;entry=dict(rva=at,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str,operand_bits=a[0].size*8 if a else None,
            immediate_bits=i.imm_size*8 if i.imm_size else None,recovered_ordinary_code=True,approved=False,alternatives=[],reasons=[])
        if op=='mul' or len(a)==1:
            entry['reasons']=['Double-width product: high half, implicit registers and flags not proved equivalent; retained'];candidates.append(entry);continue
        width=a[0].size*8;dst=i.reg_name(a[0].reg);factor=None;src=None;mem=None;guards={};provenance=None
        if len(a)==3 and a[2].type==X86_OP_IMM:
            factor=synth.signed(a[2].imm,width);src=i.reg_name(a[1].reg) if a[1].type==X86_OP_REG else None;mem=i.op_str.split(',')[1].strip() if a[1].type==X86_OP_MEM else None;provenance='encoded immediate'
        elif len(a)==2:
            if a[1].type==X86_OP_REG:
                multiplier=facts.query(at,i.reg_name(a[1].reg))
                if multiplier is not None:
                    factor,guards=multiplier;factor=synth.signed(factor,width);src=dst;provenance='constant propagated to multiplier register'
                else:
                    multiplier=facts.query(at,dst)
                    if multiplier is not None:factor,guards=multiplier;factor=synth.signed(factor,width);src=i.reg_name(a[1].reg);provenance='constant destination, commuted product'
            elif a[1].type==X86_OP_MEM:
                multiplier=facts.query(at,dst)
                if multiplier is not None:factor,guards=multiplier;factor=synth.signed(factor,width);mem=i.op_str.split(',')[1].strip();provenance='constant destination, memory source retained'
        entry.update(multiplier=factor,constant_provenance=provenance,constant_guards=sorted(guards.values(),key=lambda x:x['rva']),destination=dst,variable_source=src,memory_source=mem)
        if factor is None:entry['reasons']=['No path-independent constant proved within the bounded reaching-definition analysis'];candidates.append(entry);continue
        if width not in (16,32) or dst not in REGS or dst in ('esp','sp') or src in ('esp','sp'):
            entry['reasons']=['Width/stack-register contract needs a separate proof'];candidates.append(entry);continue
        if any(x not in (0,0x66) for x in i.prefix):
            entry['reasons']=['Address/segment/repeat/lock prefix context retained for separate proof'];candidates.append(entry);continue
        old_cycles=(synth.imul_cycles(factor) if len(a)==3 else 9)+(3 if mem else 0);entry['old_80386_cycles_estimate']=old_cycles
        entry['old_80386_cycle_bound']=[old_cycles,old_cycles] if len(a)==3 else [old_cycles,(22 if width==16 else 38)+(3 if mem else 0)]
        prefix=d.asm(f'mov {dst},{mem}',at) if mem else b''
        inputreg=dst if mem else src
        if inputreg is None:entry['reasons']=['Unsupported source'];candidates.append(entry);continue
        recipes=synth.synthesize(factor,dst,inputreg,width,max_bytes=max(1,n-len(prefix)),max_ops=4)
        for recipe in recipes:
            alt=dict(recipe);code=prefix+bytes.fromhex(recipe['bytes']);alt.update(bytes=code.hex(),size=len(code),asm=([f'mov {dst},{mem}'] if mem else [])+recipe['asm'],
                cycles_80386=recipe['cycles_80386']+(4 if mem else 0),memory_accesses=1 if mem else 0,reasons=[],approved=False)
            if len(code)!=n:alt['reasons'].append('Different size; no executed padding or per-operation detour admitted')
            if alt['cycles_80386']>=old_cycles:alt['reasons'].append('No nominal total-cycle saving')
            if at in bad:alt['reasons'].append('Overlapping recovered decodes')
            if any(at<t<at+n for t in targets):alt['reasons'].append('Known interior entry')
            if any(at<r+4 and at+n>r for r in reloc):alt['reasons'].append('Original relocation overlaps replacement; relocation migration not guessed')
            if any(at<hi and at+n>lo for lo,hi in forbidden):alt['reasons'].append('Existing compatibility patch or guard window')
            need=synth.differing_defined_flags(factor,recipe,dst,inputreg)
            proof=flag_proof(p,fw,at+n,need,at&~4095)
            if not proof['proved']:alt['reasons'].append('CF/OF not definitely overwritten before observation or possible synchronous fault')
            if any(x['rva'] in bad for x in proof['instructions']):alt['reasons'].append('Ambiguous flag-proof decode')
            alt.update(flag_proof=proof,cycles_saved_estimate=old_cycles-alt['cycles_80386'],approved=not alt['reasons'])
            entry['alternatives'].append(alt)
        approved=[x for x in entry['alternatives'] if x['approved']]
        if approved:
            best=min(approved,key=lambda x:(x['operations']+(1 if mem else 0)!=1,x['cycles_80386'],x['operations']));entry.update(approved=True,selected=best)
        else:entry['reasons']=['No recipe passes size, cycle, flag and context guards'] if recipes else ['No scratch-free recipe found within four operations and original byte budget']
        # Single-LEA multiply-plus-add fusion; all final ADD flags must be dead.
        nxt=fw.get(at+n)
        if nxt and nxt[1]=='add' and mem is None and factor in (1,2,3,4,5,8,9):
            j=facts.ins(at+n);oper=j.operands
            if len(oper)==2 and oper[0].type==X86_OP_REG and j.reg_name(oper[0].reg)==dst and oper[0].size*8==width:
                expression=None;sf=b.FAMILIES[src][0]
                if oper[1].type==X86_OP_REG and factor in (1,2,4,8):
                    base=j.reg_name(oper[1].reg)
                    if base!=dst:expression=f'{b.FAMILIES[base][0]}+{sf}*{factor}'
                elif oper[1].type==X86_OP_IMM:
                    expression=(f'{sf}*{factor}' if factor in (1,2,4,8) else f'{sf}+{sf}*{factor-1}')+f'+{oper[1].imm}'
                if expression:
                    try:
                        code=d.asm(f'lea {dst},[{expression}]',at);end=at+n+j.size;why=[]
                        if len(code)!=end-at:why.append('Fusion changes byte count')
                        if any(at<t<end for t in targets):why.append('Interior branch/entry to the original ADD')
                        if any(at<r+4 and end>r for r in reloc):why.append('Relocation overlaps fusion')
                        if at in bad or at+n in bad:why.append('Ambiguous recovered decode')
                        if any(at<hi and end>lo for lo,hi in forbidden):why.append('Existing compatibility guard/patch window')
                        proof=flag_proof(p,fw,end,{'CF','PF','AF','ZF','SF','OF'},at&~4095)
                        if not proof['proved']:why.append('Final ADD flags not definitely dead')
                        entry['multiply_add_fusion']=dict(bytes=code.hex(),asm=f'lea {dst},[{expression}]',old_bytes=p.get_data(at,end-at).hex(),flag_proof=proof,reasons=why,approved=not why)
                    except Exception:pass
        candidates.append(entry)
    unrooted=[dict(rva=at,bytes=p.get_data(at,n).hex(),asm=op+' '+args,reason='Linear byte decode not reached from accepted ordinary roots; never patch authority') for at,(n,op,args) in fw.items() if op in ('imul','mul') and at not in edges and at<cut]
    return dict(**row,candidates=candidates,unrooted_byte_decodes=unrooted,roots=len(roots),decoded_instructions=len(edges),ambiguous_instructions=len(bad),unresolved_control_boundaries=unknown,
        approved=sum(x['approved'] for x in candidates),single_instruction_approved=sum(x['approved'] and x['selected']['operations']+(1 if x['memory_source'] else 0)==1 for x in candidates),
        source_SHA_verified=True,scope='PE32 32-bit executable sections; 66H/67H decoded, implicit double-width forms retained; rooted ordinary paths only',
        runtime_CPU_selector_integrated=False,original_486_and_higher_bytes_retained=True,search_limits=dict(operations=4,original_byte_budget=True,constant_predecessor_depth=28,flags_depth=24,flags_nodes=160))

def analysis_key(row):
    raw=Path(row['path']).read_bytes();assert d.sha(raw)==row['sha256'];p=d.pefile.PE(data=raw,fast_load=True);p.parse_data_directories(directories=[0,5])
    cut=min((s.VirtualAddress for s in p.sections if s.Name.startswith(b'.386')),default=p.OPTIONAL_HEADER.SizeOfImage)
    sections=[(s.VirtualAddress,s.Misc_VirtualSize,s.SizeOfRawData,s.Characteristics,d.sha(s.get_data()[:max(0,cut-s.VirtualAddress)])) for s in p.sections if s.Characteristics&0x20000000 and s.VirtualAddress<cut]
    reloc=[(e.rva,e.type,p.get_data(e.rva,4).hex()) for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for e in block.entries if e.type]
    exports=sorted(x.address for x in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if not x.forwarder)
    signature=dict(module=row['module'],base=p.OPTIONAL_HEADER.ImageBase,entry=p.OPTIONAL_HEADER.AddressOfEntryPoint,cut=cut,sections=sections,relocations=reloc,exports=exports)
    return d.sha(json.dumps(signature,sort_keys=True).encode())

def main():
    assert json.loads((O/'research-tests.json').read_text())['status']=='PASS','Validate the analysis engine before the whole-media run'
    source=json.loads((O/'current-media.json').read_text());assert source['status']=='PASS';RUN.mkdir(exist_ok=True)
    engine={name:d.sha((R/name).read_bytes()) for name in ('audit_arithmetic_exhaustive_v42.py','synthesize_arithmetic_v42.py','audit_strength_v42.py')}
    engine_dir=RUN/'engine';engine_dir.mkdir(exist_ok=True)
    for name,h in engine.items():
        target=engine_dir/name
        if target.exists():assert d.sha(target.read_bytes())==h,'Changed engine; start a new report generation'
        else:target.write_bytes((R/name).read_bytes())
    completed={p.stem.split('.')[0] for p in RUN.glob('*.json.gz')};rows=sorted(source['modules'],key=lambda x:(x['module'] not in PRIORITY,PRIORITY.index(x['module']) if x['module'] in PRIORITY else 99,x['module'],x['sha256']))
    cache={}
    for ix,row in enumerate(rows):
        if row['sha256'] in completed:continue
        start=time.monotonic();key=analysis_key(row);target=RUN/(row['sha256']+'.json.gz')
        if key in cache:
            with gzip.open(cache[key],'rt',encoding='utf-8') as f:report=json.load(f)
            report.update(**row,analysis_reused_from_sha256=report['sha256'])
        else:report=analyze(row)
        Constants.ins.cache_clear();report['exact_code_control_flow_and_relocation_analysis_key']=key
        with gzip.open(target,'wt',encoding='utf-8') as f:json.dump(report,f,separators=(',',':'))
        cache.setdefault(key,target)
        print(ix+1,'/',len(rows),row['module'],'IMUL/MUL',len(report['candidates']),'approved',report['approved'],'single',report['single_instruction_approved'],'seconds',round(time.monotonic()-start,1),flush=True)
    reports=[];counts=collections.Counter();constants=collections.Counter();immediates=collections.Counter();rejections=collections.Counter()
    for row in rows:
        with gzip.open(RUN/(row['sha256']+'.json.gz'),'rt',encoding='utf-8') as f:rep=json.load(f)
        candidates=rep.pop('candidates');unrooted=rep.pop('unrooted_byte_decodes');rep.pop('unresolved_control_boundaries');rep['report']=str(RUN/(row['sha256']+'.json.gz'));reports.append(rep)
        counts.update(dict(images=1,rooted_multiply_sites=len(candidates),unrooted_byte_decodes=len(unrooted),approved=rep['approved'],single_instruction_approved=rep['single_instruction_approved']))
        for c in candidates:
            if c.get('multiplier') is not None:constants[str(c['multiplier'])]+=1
            if c.get('immediate_bits'):immediates[str(c['immediate_bits'])]+=1
            for reason in c['reasons']:rejections[reason]+=1
    report=dict(status='STATIC_INVESTIGATION_COMPLETE_LAB_VALIDATION_REQUIRED',analysis_engine_sha256=engine,iso=source['iso'],iso_sha256=source['iso_sha256'],modules=reports,counts=dict(counts),constants=dict(constants),immediate_encoding_bits=dict(immediates),rejection_categories=dict(rejections),
        no_production_binary_ISO_or_VM_modified=True,all_earlier_revisions_preserved=True,all_sequence_searches_bounded=True,unresolved_indirect_control_flow_precludes_universal_coverage_claim=True)
    (O/'audit-complete.json').write_text(json.dumps(report,indent=2)+'\n');print('COMPLETE',dict(counts),flush=True)

if __name__=='__main__':main()
