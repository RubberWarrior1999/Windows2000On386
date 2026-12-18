"""Whole-corpus register-copy windows, SSA endpoints and bounded synthesis.

Register-only windows stop before every memory/control/partial-width operation.
All eight full GPRs and unchanged EFLAGS are observable at the endpoint. Byte
matches are hypotheses until independently reached by recursive CFG decoding.
"""
import argparse,collections,hashlib,json,re,time,sys
from pathlib import Path
from active_helpers_v58 import R,O,read,save,sha,current_rows
from portable_arithmetic_proofs_v56 import dependency
import portable_div_xchg_v57 as g
from portable_register_model_v57 import execute
sys.path.insert(0,str(R.parent/'superopt-shared-ssa-v58'))
from temporary_ssa import SSA,Access
MOV_RUN=re.compile(rb'(?:[\x89\x8b][\xc0-\xff]){3,16}')
PRIORITY={'win32k.sys','gdi32.dll','ntdll.dll','ntoskrnl.exe','ntkrnlmp.exe','msvcrt.dll','vga.dll','vga.drv','dibeng.dll'}
def copy_ssa(raw):
    state=list(range(8));versions=[0]*8;trace=[];shared=SSA()
    for off in range(0,len(raw),2):
        op,m=raw[off:off+2];a=(m>>3)&7;b=m&7;dst,src=(a,b) if op==0x8b else (b,a)
        old=versions[dst];versions[dst]+=1;state[dst]=state[src]
        shared.move(Access(g.GPRS[dst]),Access(g.GPRS[src]))
        trace.append(dict(offset=off,destination=g.GPRS[dst],version=versions[dst],redefines=old,source=g.GPRS[src],source_version=versions[src] if src!=dst else old,origin=g.GPRS[state[src]]))
    assert all(shared.lanes[g.GPRS[i]]==tuple((g.GPRS[origin],bit,0) for bit in range(32)) for i,origin in enumerate(state))
    return tuple(state),trace
def scan():
    pefile=dependency('pefile');rows=[];images=[];failures=[];began=time.monotonic()
    inv=read(O/'inventory.json');active=collections.defaultdict(list)
    for r in inv['sites']:
        if r['classification']=='ACTIVE_JMP_EXACT_HELPER':active[r['source_sha256']].append(r['rva'])
    for source in inv['images']:
        path=Path(source['path']);blob=path.read_bytes();assert sha(blob)==source['sha256'];pe=pefile.PE(data=blob,fast_load=True);count=0
        for sec in pe.sections:
            if not sec.Characteristics&0x20000000:continue
            data=sec.get_data()
            for m in MOV_RUN.finditer(data):
                run=m.group();state,trace=copy_ssa(run)
                if state[4]!=4 or state[5]!=5:continue # private PIT stack/counter invariant
                if tuple(state)==tuple(range(8)):continue
                changed=[n for n in range(8) if state[n]!=n]
                if len(changed)>4:continue
                if len(run)<=2*len(changed):continue
                rva=sec.VirtualAddress+m.start();count+=1
                rows.append(dict(module=source['module'],binary=str(path),source_sha256=source['sha256'],rva=rva,file_offset=pe.get_offset_from_rva(rva),before=run.hex(),bytes=len(run),
                    final_origins=state,ssa=trace,following_bytes=pe.get_data(rva+len(run),16).hex(),mode=32,classification='BYTE_MATCH_REQUIRES_CFG',
                    active_helper_sites=active[source['sha256']],priority=(200 if active[source['sha256']] else 0)+(100 if source['module'].lower() in PRIORITY else 0),integration_approved=False))
        images.append(dict(module=source['module'],sha256=source['sha256'],matches=count))
    rows.sort(key=lambda x:(-x['priority'],-x['bytes'],x['module'],x['rva']))
    save('corpus-copy-windows.json',dict(windows=rows,images=images,missing_images=inv['missing_images'],seconds=time.monotonic()-began,
        scope='All executable sections of every available current Windows 2000 PE; byte hypotheses, not linear-disassembly certificates',non_PE='Not modeled by this USE32 pass'))
    print('COPY SCAN',len(images),'images',len(rows),'windows',len({tuple(x['final_origins']) for x in rows}),'SSA endpoints',flush=True)
def reachable(pe,cs,limit=200000):
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    pe.parse_data_directories(directories=[0]);roots={pe.OPTIONAL_HEADER.AddressOfEntryPoint}
    roots.update(x.address for x in getattr(getattr(pe,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if not x.forwarder)
    def code(rva):return any(s.Characteristics&0x20000000 and s.VirtualAddress<=rva<s.VirtualAddress+min(s.Misc_VirtualSize,s.SizeOfRawData) for s in pe.sections)
    todo=[(r,r) for r in roots if code(r)];known={};indirect=[]
    while todo and len(known)<limit:
        at,owner=todo.pop()
        while at not in known and code(at) and len(known)<limit:
            ins=next(md.disasm(pe.get_data(at,15),at,count=1),None)
            if ins is None:break
            known[at]=(ins.size,owner);nxt=at+ins.size
            if ins.group(cs.CS_GRP_JUMP) or ins.group(cs.CS_GRP_CALL):
                if ins.operands and ins.operands[0].type==cs.x86.X86_OP_IMM:
                    target=ins.operands[0].imm&0xffffffff
                    if code(target):todo.append((target,target if ins.group(cs.CS_GRP_CALL) else owner))
                else:indirect.append(at)
                if ins.mnemonic=='jmp':break
            if ins.group(cs.CS_GRP_RET) or ins.mnemonic in ['int','iret','iretd','ud2','hlt']:break
            at=nxt
    return known,dict(decoded_instructions=len(known),budget_exhausted=bool(todo),indirect_sites=indirect,all_indirect_entries_closed=False)
def proof(old,new,context,z,cs):
    decoder=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);decoder.detail=True
    for blob in (old,new):
        decoded=list(decoder.disasm(blob,0))
        assert sum(i.size for i in decoded)==len(blob),'Incomplete instruction decoding is not a proof'
        assert all(i.mnemonic=='lea' or all(o.type!=cs.x86.X86_OP_MEM for o in i.operands) for i in decoded),'Memory events require a separate exception model'
    initial={r:z.BitVec('initial_'+r,32) for r in g.GPRS};a=execute(old,initial,z,cs);b=execute(new,initial,z,cs)
    # The supported grammar does not alter any EFLAGS bit, segments, memory or stack.
    assert not a['undefined'] and not b['undefined'];s=z.Solver();s.set(timeout=5000)
    s.add(z.Or(*[a['regs'][r]!=b['regs'][r] for r in g.GPRS],*[a['flags'][f]!=b['flags'][f] for f in a['flags']]))
    query=s.to_smt2();key=sha(json.dumps([context,query],sort_keys=True).encode());folder=O/'proofs';folder.mkdir(exist_ok=True,parents=True);p=folder/(key+'.json')
    if p.exists():
        try:
            prior=read(p)
            if prior['result']=='unsat' and sha((folder/(key+'.smt2')).read_bytes())==prior['query_sha256']:return dict(prior,cache_hit=True)
        except (OSError,ValueError,KeyError):pass
    result=str(s.check());(folder/(key+'.smt2')).write_text(query);record=dict(result=result,contract=context,query_sha256=sha(query.encode()),query=str(folder/(key+'.smt2')),cache_hit=False,
        counterexample=str(s.model()) if result=='sat' else None,unknown_reason=s.reason_unknown() if result=='unknown' else None)
    temporary=p.with_suffix('.tmp');temporary.write_text(json.dumps(record,indent=2));temporary.replace(p);return record
def synthesize(limit=64):
    z=dependency('z3');cs=dependency('capstone');pefile=dependency('pefile');data=read(O/'corpus-copy-windows.json');model_sha=sha((R/'portable_register_model_v57.py').read_bytes())
    original_atoms=g.atoms
    g.atoms=lambda *a,**k:[x for x in original_atoms(*a,**k) if x[0] in ['mov','xchg'] or x[0]=='lea' and x[3] is None and x[4]==0]
    grammar_cache={};cfg_cache={};results=[];attempted=0;rejected=[]
    for window in data['windows']:
        key=tuple(window['final_origins']);initial={r:g.form(r) for r in g.GPRS};goals={g.GPRS[i]:g.form(g.GPRS[v]) for i,v in enumerate(key) if i!=v}
        if key not in grammar_cache:
            if len(grammar_cache)>=limit:continue
            involved=sorted(set(goals)|{g.GPRS[v] for i,v in enumerate(key) if i!=v},key=g.GPRS.index)
            mutable=[r for r in involved if r not in ['esp','ebp']]
            grammar_cache[key]=[g.synthesize(goals,size,mutable=mutable,sources=involved,multipliers=[],displacements=[0],max_depth=3,max_nodes=32000,beam=128) for size in [5,6]]
        proposals=[p for group in grammar_cache[key] for p in group['candidates'] if p['bytes']<window['bytes']]
        if not proposals:continue
        identity=window['source_sha256']
        if identity not in cfg_cache:
            blob=Path(window['binary']).read_bytes();assert sha(blob)==identity;pe=pefile.PE(data=blob,fast_load=True);cfg_cache[identity]=reachable(pe,cs)
        cfg,coverage=cfg_cache[identity];starts=range(window['rva'],window['rva']+window['bytes'],2)
        evidence=all(at in cfg and cfg[at][0]==2 for at in starts)
        if not evidence:rejected.append(dict(module=window['module'],rva=window['rva'],reason='No recursive CFG evidence at every instruction'));continue
        old=bytes.fromhex(window['before']);alternatives=[]
        for candidate in proposals:
            new=bytes.fromhex(candidate['hex']);contract=dict(project='windows2000',image_sha256=identity,rva=window['rva'],before=old.hex(),after=new.hex(),mode=32,model_sha256=model_sha,
                preconditions=True,observables='all eight complete GPRs, all EFLAGS; segments/memory/stack unchanged',exception_contract='Register-only window; exact endpoint before unchanged following instruction; fetch faults, relocated PCs and entry closure require integration proof',integration_certificate=None)
            p=proof(old,new,contract,z,cs);attempted+=1
            if p['result']=='unsat':alternatives.append(dict(candidate,proof=p,bytes_saved=len(old)-len(new)))
        if alternatives:
            functions={cfg[a][1] for a in starts};active_functions={cfg[a][1] for a in window['active_helper_sites'] if a in cfg}
            results.append(dict(window,classification='RECURSIVE_CFG_REACHED_WINDOW',function_roots=sorted(functions),same_function_as_active_helper=bool(functions&active_functions),cfg_coverage=coverage,
                alternatives=alternatives,all_entries_closed=False,certified_free_bytes=0,exception_integration_certified=False))
            print('PROVED',window['module'],hex(window['rva']),len(alternatives),flush=True)
    save('synthesis.json',dict(windows=results,SMT_attempts=attempted,rejected=rejected,grammar_endpoints=len(grammar_cache),endpoint_budget=limit,
        unsearched_endpoints=len({tuple(x['final_origins']) for x in data['windows']}-set(grammar_cache)),grammar_budget_exhaustions=sum(g['budget_exhausted'] for groups in grammar_cache.values() for g in groups),
        no_foreign_offsets_measurements_certificates=True,global_optimality_proved=False,ISO_changes=0))
if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('action',choices=['scan','synthesize']);ap.add_argument('--endpoints',type=int,default=64);a=ap.parse_args()
    scan() if a.action=='scan' else synthesize(a.endpoints)
