"""Conservative, read-only contract triage of source-bound observed API callers.

Profile rows use the frozen loader mapping, not a historical generation certificate.
Normal liveness is kept separate from entry, alias, MMU, and exception contracts.
"""
import collections,json
from perf_storage_v59 import R,sha
from portable_arithmetic_proofs_v56 import dependency

OUT=R/'reports/performance-v64/crypt-contracts'
cs=dependency('capstone');pefile=dependency('pefile');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
EAX_PARTS={'eax','ax','al','ah'}

def instruction(pe,at):return next(md.disasm(pe.get_data(at,15),at,count=1),None)
def item(i):return dict(RVA=i.address,bytes=i.bytes.hex(),assembly=i.mnemonic+' '+i.op_str)

def following_contract(pe,start,max_steps=32):
    """Prove a bounded syntactic kill-before-use condition on every explored edge."""
    todo=[(start,False,False,[])];seen=set();closed=[];blocked=[];reads=[]
    while todo:
        at,eax_dead,cf_dead,path=todo.pop();key=(at,eax_dead,cf_dead)
        if key in seen:
            blocked.append(dict(RVA=at,reason='cycle_or_shared_state_requires_CFG_fixpoint'));continue
        seen.add(key)
        if len(path)>=max_steps or len(seen)>128:
            blocked.append(dict(RVA=at,reason='budget'));continue
        i=instruction(pe,at)
        if i is None:blocked.append(dict(RVA=at,reason='decode'));continue
        path=path+[item(i)];rr,rw=i.regs_access();read={i.reg_name(r) for r in rr};write={i.reg_name(r) for r in rw}
        zero=i.mnemonic in ['xor','sub'] and len(i.operands)==2 and all(o.type==cs.x86.X86_OP_REG for o in i.operands) and i.operands[0].reg==i.operands[1].reg
        if not eax_dead and read&EAX_PARTS and not (zero and i.reg_name(i.operands[0].reg)=='eax'):
            blocked.append(dict(RVA=at,reason='old_result_used_before_full_EAX_redefinition',trace=path));continue
        if not cf_dead and i.eflags&getattr(cs.x86,'X86_EFLAGS_TEST_CF'):
            blocked.append(dict(RVA=at,reason='CF_observed_before_redefinition',trace=path));continue
        if i.mnemonic in ['call','ret','retf','iret','iretd','int','sysenter','syscall']:
            blocked.append(dict(RVA=at,reason='ABI_or_exception_boundary_before_convergence',trace=path));continue
        if i.mnemonic!='lea' and any(o.type==cs.x86.X86_OP_MEM for o in i.operands):reads.append(item(i))
        if 'eax' in write:eax_dead=True
        cfkill=sum(getattr(cs.x86,'X86_EFLAGS_'+prefix+'_CF') for prefix in ['MODIFY','RESET','SET'])
        if i.eflags&cfkill:cf_dead=True
        if eax_dead and cf_dead:closed.append(dict(after=at+i.size,trace=path));continue
        if i.group(cs.CS_GRP_JUMP):
            if i.operands[0].type!=cs.x86.X86_OP_IMM:blocked.append(dict(RVA=at,reason='indirect_jump'));continue
            todo.append((i.operands[0].imm,eax_dead,cf_dead,path))
            if i.mnemonic!='jmp':todo.append((at+i.size,eax_dead,cf_dead,path))
        else:todo.append((at+i.size,eax_dead,cf_dead,path))
    return dict(normal_liveness_closed=bool(closed) and not blocked,convergence=closed,blockers=blocked,memory_observers_before_convergence=reads,states=len(seen))

def resolve_call(pe,ret,imports):
    options=[]
    for size in [2,6]:
        i=instruction(pe,ret-size)
        if i is None or i.mnemonic!='call' or i.size!=size:continue
        o=i.operands[0];ref=None;definition=None
        if o.type==cs.x86.X86_OP_MEM and not o.mem.base and not o.mem.index:ref=imports.get(o.mem.disp)
        elif o.type==cs.x86.X86_OP_REG:
            reg=i.reg_name(o.reg)
            # A source-local reaching definition only. Interior/indirect entries stay open.
            for back in range(6,65):
                seq=list(md.disasm(pe.get_data(i.address-back,back),i.address-back))
                if not seq or seq[-1].address+seq[-1].size!=i.address:continue
                for x in reversed(seq):
                    if x.group(cs.CS_GRP_JUMP) or x.mnemonic in ['call','ret']:break
                    _,wr=x.regs_access()
                    if reg in {x.reg_name(r) for r in wr}:
                        if x.mnemonic=='mov' and len(x.operands)==2 and x.operands[0].type==cs.x86.X86_OP_REG and x.reg_name(x.operands[0].reg)==reg:
                            m=x.operands[1]
                            if m.type==cs.x86.X86_OP_MEM and not m.mem.base and not m.mem.index:
                                ref=imports.get(m.mem.disp);definition=item(x)
                        break
                if ref:break
        if ref:options.append((i,ref,definition))
    return options

def argument_window(pe,call):
    push=instruction(pe,call.address-1)
    if push is None or push.mnemonic!='push' or push.bytes!=b'\x50':return None
    found=[]
    for n in range(2,9):
        lea=instruction(pe,push.address-n)
        if lea is None or lea.mnemonic!='lea' or lea.size!=n or lea.bytes[0]!=0x8d:continue
        if lea.operands[0].type!=cs.x86.X86_OP_REG or lea.reg_name(lea.operands[0].reg)!='eax':continue
        mem=lea.operands[1].mem
        if mem.segment or mem.base==cs.x86.X86_REG_ESP or mem.index==cs.x86.X86_REG_ESP:continue
        found.append(lea)
    if len(found)!=1:return None
    lea=found[0];raw=bytearray(lea.bytes);raw[1]=(raw[1]&0xc7)|8
    return lea,bytes(raw)

def memory_encodings(mem,regfield):
    """Equivalent RM forms with the same base/index and default segment."""
    names=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];base=md.reg_name(mem.base) if mem.base else None;index=md.reg_name(mem.index) if mem.index else None
    if mem.segment or (base and base not in names) or (index and index not in names) or index=='esp':return []
    disp=mem.disp&0xffffffff;signed=disp if disp<0x80000000 else disp-0x100000000
    forms=[]
    for mod in [0,1,2]:
        if mod==0 and base is not None and (disp or base=='ebp'):continue
        if mod==1 and (base is None or not -128<=signed<=127):continue
        if mod==2 and base is None:continue
        for sib in [False,True]:
            if not sib and (index or base=='esp'):continue
            if base is None and index and not sib:continue
            if base is None and mod!=0:continue
            if sib:
                scale={1:0,2:1,4:2,8:3}.get(mem.scale,0) if index else 0
                tail=bytes([(scale<<6)|((names.index(index) if index else 4)<<3)|(names.index(base) if base else 5)])
                rm=4
            else:rm=names.index(base) if base else 5;tail=b''
            displacement=disp.to_bytes(4,'little') if mod==2 or base is None else bytes([disp&255]) if mod==1 else b''
            forms.append(bytes([(mod<<6)|(regfield<<3)|rm])+tail+displacement)
    return sorted(set(forms),key=lambda b:(len(b),b))

def general_windows(pe,call,kind):
    """MOV-to-ECX plus native locked RMW, including exact-size SIB variants."""
    windows=[];specific=argument_window(pe,call)
    if specific:
        lea,newlea=specific;windows.append((lea.address,[newlea],'LEA_EAX_PUSH_EAX'))
    pushes=[]
    for size in range(1,8):
        i=instruction(pe,call.address-size)
        if i and i.mnemonic=='push' and i.size==size and i.operands[0].size==4 and i.bytes[0] not in [0x66,0x67]:pushes.append(i)
    # An ambiguous backwards decode is not a source instruction boundary proof.
    if len(pushes)==1:
        push=pushes[0];arg=push.operands[0]
        if arg.type==cs.x86.X86_OP_REG:
            name=push.reg_name(arg.reg);names=['eax','ecx','edx','ebx','esp','ebp','esi','edi']
            if name in names and name!='esp':windows.append((push.address,[b'' if name=='ecx' else bytes([0x8b,0xc8|names.index(name)])],'PUSH_REGISTER'))
        elif arg.type==cs.x86.X86_OP_MEM and push.addr_size==4:
            windows.append((push.address,[b'\x8b'+rm for rm in memory_encodings(arg.mem,1)],'PUSH_MEMORY'))
    suffixes=['f0ff01','f0ff4100','f0ff0421','f0ff442100','f0ff8100000000','f0ff842100000000']
    if kind==2:suffixes=[x[:4]+format(int(x[4:6],16)|8,'02x')+x[6:] for x in suffixes]
    result=[]
    for at,loads,family in windows:
        old=pe.get_data(at,call.address+call.size-at)
        variants=sorted({load+bytes.fromhex(tail) for load in loads for tail in suffixes},key=lambda b:(len(b),b))
        for new in variants:
            if len(new)>len(old):continue
            result.append(dict(RVA=at,old=old.hex(),new=new.hex(),old_bytes=len(old),new_bytes=len(new),exact_size=len(old)==len(new),potential_bytes_saved=len(old)-len(new),size_saving_certified=0,family=family))
    return result

def main():
    OUT.mkdir(exist_ok=True);observed=json.loads((R/'reports/performance-v64/callers/result.json').read_text())['rows']
    grouped={}
    for row in observed:
        if not row.get('image'):continue
        key=(row['module']['name'],row['return_RVA'],row['kind'])
        if key not in grouped:grouped[key]=dict(seed=row,hits=0,contexts=0,samples=[])
        g=grouped[key];g['hits']+=row['hits'];g['contexts']+=1
        g['samples'].append({k:row[k] for k in ['CR3','ESP','operand','hits']})
    sources={};sites=[]
    for (name,ret,kind),g in sorted(grouped.items()):
        row=g['seed'];path=row['image']
        if name not in sources:
            assert sha(path)==row['image_SHA256'];pe=pefile.PE(path)
            imports={i.address:dict(name=i.name.decode() if i.name else None,module=d.dll.decode(),IAT_RVA=i.address-pe.OPTIONAL_HEADER.ImageBase) for d in getattr(pe,'DIRECTORY_ENTRY_IMPORT',[]) for i in d.imports}
            sources[name]=(pe,imports)
        pe,imports=sources[name];expected='InterlockedIncrement' if kind==1 else 'InterlockedDecrement';calls=resolve_call(pe,ret,imports)
        calls=[c for c in calls if c[1]['name']==expected]
        record=dict(module=name,image=path,image_SHA256=row['image_SHA256'],return_RVA=ret,kind=kind,observed_UD_deliveries=g['hits'],observed_contexts=g['contexts'],samples=g['samples'],historical_generation_certified=False,integration_approved=False)
        record['following']=following_contract(pe,ret)
        if len(calls)!=1:record['call_resolution']='unresolved_or_ambiguous'
        else:
            call,ref,definition=calls[0];record.update(call=item(call),API=ref,register_IAT_definition=definition,call_resolution='source_local_definition; all-entry dominance still open')
            variants=general_windows(pe,call,kind)
            if variants:
                record['alternatives']=variants
                # Exact size preferred for contracts; sizes are not measured costs.
                record['proposal']=min(variants,key=lambda v:(not v['exact_size'],v['RVA'],v['new_bytes'],v['new']))
                at=min(v['RVA'] for v in variants)
                record['relocations_in_window']=[e.rva for b in getattr(pe,'DIRECTORY_ENTRY_BASERELOC',[]) for e in b.entries if e.type and at<=e.rva<ret]
                record['normal_contract_candidate']=record['following']['normal_liveness_closed'] and not record['relocations_in_window']
        record['open_contracts']=['all reachable and indirect entries','object ownership and removed stack-shadow aliases','MMU, permissions, COW and same-width atomicity','fault recovery and asynchronous consumers','code observers and Ring3 performance']
        sites.append(record)
    promising=[s for s in sites if s.get('normal_contract_candidate')]
    modules=collections.Counter(s['module'] for s in promising)
    result=dict(source_modules=len(sources),unique_observed_callsites=len(sites),normal_contract_candidates=len(promising),candidate_modules=dict(modules),exact_size_candidates=sum(s['proposal']['exact_size'] for s in promising),sites=sites,source_model_SHA256=sha(__file__),scope='42 extracted active system module sources associated with the captured callers; not the entire installed corpus. Profile hits are #UD deliveries, not unique API completions or certified historical ownership.',certified_bytes=0,assigned_bytes=0,reused_bytes=0,production_promoted=False)
    result['normal_liveness_only_sites']=sum(s['following']['normal_liveness_closed'] for s in sites)
    result['encoding_costs_not_measured']=True
    (OUT/'system-module-candidates-r2.json').write_text(json.dumps(result,indent=2))
    print('MODULE_TRIAGE',len(sources),len(sites),len(promising),dict(modules),flush=True)
    for x in sorted(promising,key=lambda s:-s['observed_UD_deliveries'])[:20]:print(x['module'],hex(x['proposal']['RVA']),x['observed_UD_deliveries'],x['proposal']['old_bytes'],x['proposal']['new_bytes'],flush=True)

if __name__=='__main__':main()
