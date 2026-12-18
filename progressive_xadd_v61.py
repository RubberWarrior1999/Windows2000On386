"""Bounded path-sensitive SSA beyond first use; full-state proofs at boundaries."""
import collections,json,sys,time
from pathlib import Path
from active_helpers_v58 import R,read,sha,dependency
from contracts_v61 import OUT,put,prove,G

def main():
    z=dependency('z3');cs=dependency('capstone');pf=dependency('pefile');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    inv=read(R/'reports/helper-closure-v59/inventory.json');images={i['image_sha256']:i for i in inv['images']};sites={s['id']:s for s in inv['sites']};prior=read(R/'reports/atomic-graph-v60/XADD-compatible-proposals.json');rows=[];cache={};began=time.monotonic()
    fingerprint=sha((Path(__file__).read_bytes()+Path(G.__file__).read_bytes()));folder=OUT/'SSA-checkpoints'/fingerprint;folder.mkdir(parents=True,exist_ok=True)
    for previous in prior['rows']:
        if previous['purpose']!='atomic_compatibility' or previous['status']!='SOURCE_REDEFINITION_NOT_PROVED_BEFORE_OBSERVATION':continue
        path=folder/(sha(previous['site'].encode())+'.json')
        if path.exists():rows.append(read(path));continue
        site=sites[previous['site']];identity=site['image_sha256'];row=dict(site=site['id'],module=site['module'],image_sha256=identity,RVA=site['rva'],CPU='am386-dx40',integration_certificate=None,levels=[16,32,64],paths=[],queries=0)
        if identity not in cache:
            raw=Path(images[identity]['path']).read_bytes();assert sha(raw)==identity;cache[identity]=pf.PE(data=raw,fast_load=True)
        pe=cache[identity];start=previous['instruction_RVA'];ins=next(md.disasm(pe.get_data(start,15),start,count=1));source=ins.reg_name(ins.operands[1].reg)
        if source not in G.REGS or ins.operands[1].size!=4:row.update(status='UNSUPPORTED_WIDTH');path.write_text(json.dumps(row));rows.append(row);continue
        initial=G.initial(z);memory=z.BitVec('old_memory',32);old=G.clone(initial);new=G.clone(initial);old['regs'][source]=memory;_,flags=G.arithmetic(memory,initial['regs'][source],z);old['flags'].update(flags);new['flags'].update(flags)
        work=[(start+ins.size,old,new,z.BoolVal(True),[],set())];all_proved=True;derived=False;paths=0;overflow=False
        def answer(expr):
            row['queries']+=1;q=z.simplify(expr)
            if z.is_false(q):return 'unsat'
            s=z.Solver();s.set(timeout=200);s.add(q);return str(s.check())
        while work:
            at,a,b,predicate,trace,visited=work.pop();paths+=1
            if paths>16:overflow=True;all_proved=False;row['paths'].append(dict(status='PATH_BUDGET',RVA=at));break
            while True:
                diff=G.different(a,b,z)
                if answer(z.And(predicate,diff))=='unsat':
                    proof=prove('progressive-'+site['id']+'-'+str(paths),z.And(predicate,diff),z,dict(image_sha256=identity,site_RVA=site['rva'],endpoint_RVA=at,full_GPR=True,flags=True,scope='Successful identical abstract RMW; same-path register suffix; entries/faults/concurrency not certified'))
                    row['paths'].append(dict(status='UNSAT_ENDPOINT',endpoint_RVA=at,instructions=trace,proof=proof));break
                if at in visited or len(trace)>=64:
                    all_proved=False;row['paths'].append(dict(status='LOOP_OR_DEPTH_BUDGET',RVA=at,steps=len(trace)));break
                visited=visited|{at};i=next(md.disasm(pe.get_data(at,15),at,count=1),None)
                if i is None:all_proved=False;row['paths'].append(dict(status='UNDECODABLE',RVA=at));break
                if i.mnemonic=='jmp' and i.operands[0].type==cs.x86.X86_OP_IMM:
                    trace=trace+[dict(RVA=at,bytes=i.bytes.hex(),assembly=i.mnemonic+' '+i.op_str)];at=i.operands[0].imm&0xffffffff;continue
                if i.group(cs.CS_GRP_JUMP):
                    try:
                        ca=G.condition(i.mnemonic,a,z);cb=G.condition(i.mnemonic,b,z)
                        if answer(z.And(predicate,ca!=cb))!='unsat':raise ValueError('Divergent branch requires paired-path/reconvergence proof')
                        trace=trace+[dict(RVA=at,bytes=i.bytes.hex(),assembly=i.mnemonic+' '+i.op_str)]
                        for take,target in [(ca,i.operands[0].imm&0xffffffff),(z.Not(ca),at+i.size)]:
                            pred=z.And(predicate,take)
                            if answer(pred)!='unsat':work.append((target,G.clone(a),G.clone(b),pred,trace,visited))
                        break
                    except ValueError as exc:all_proved=False;row['paths'].append(dict(status='CONDITIONAL_PATH_NOT_CLOSED',RVA=at,reason=str(exc)));break
                if i.mnemonic!='lea' and any(o.type==cs.x86.X86_OP_MEM for o in i.operands) or any(i.group(g) for g in [cs.CS_GRP_CALL,cs.CS_GRP_RET,cs.CS_GRP_INT]):
                    all_proved=False;row['paths'].append(dict(status='MEMORY_OR_CALL_OBSERVATION',RVA=at,assembly=i.mnemonic+' '+i.op_str,steps=len(trace)));break
                try:
                    a=G.step(a,i,z,cs);b=G.step(b,i,z,cs);trace=trace+[dict(RVA=at,bytes=i.bytes.hex(),assembly=i.mnemonic+' '+i.op_str)]
                    if any(o.type==cs.x86.X86_OP_REG and G.ALIASES.get(i.reg_name(o.reg),('',))[0]==source for o in i.operands):derived=True
                    at+=i.size
                except (ValueError,AssertionError) as exc:all_proved=False;row['paths'].append(dict(status='UNSUPPORTED_SEMANTICS',RVA=at,reason=str(exc),steps=len(trace)));break
        row.update(status='CONDITIONAL_ALL_PATH_ENDPOINTS_UNSAT' if all_proved and row['paths'] else 'NOT_CERTIFIED',derived_or_partial_use_examined=derived,paths_explored=paths,branch_or_depth_budget_exhausted=overflow)
        temp=path.with_suffix('.tmp');temp.write_text(json.dumps(row));temp.replace(path);rows.append(row)
        if len(rows)%100==0:print('SSA',len(rows),flush=True)
    assert len(rows)==2590
    put('progressive-XADD.json',dict(rows=rows,counts=dict(collections.Counter(r['status'] for r in rows)),boundary_counts=dict(collections.Counter(p['status'] for r in rows for p in r.get('paths',[]))),elapsed_seconds=time.monotonic()-began,checkpoint_fingerprint=fingerprint,source_only_hypotheses=True,remaining_memory_paths_require_exception_contracts=True))
    print('SSA COMPLETE',dict(collections.Counter(r['status'] for r in rows)),flush=True)

if __name__=='__main__':main()
