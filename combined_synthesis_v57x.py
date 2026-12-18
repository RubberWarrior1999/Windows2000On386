"""Source-derived DIV affine relations plus multi-output MOV/XCHG synthesis.

Read-only: a final CMP kills arithmetic flags. Windows with any data access,
partial operand, interior CFG leader or unmodeled instruction fail closed.
Unknown indirect entries remain an explicit integration obligation.
"""
import hashlib,json,time
from pathlib import Path
import portable_div_xchg_v57 as g
from portable_division_audit_v57 import graphs,blocks_for
from portable_register_model_v57 import execute
from portable_arithmetic_proofs_v56 import dependency
from ssa_division_v57x import analyze
from proof_cache_v57x import prove,O
R=Path(__file__).resolve().parent

def value(i,o,state):
    if o.type==1 and o.size==4:return state[i.reg_name(o.reg)]
    if o.type==2:return g.form(constant=o.imm)
    raise ValueError('Unsupported affine operand')

def affine(program,initial):
    state=dict(initial)
    for i in program:
        a=i.operands;op=i.mnemonic
        if op=='cmp':continue
        assert a[0].type==1 and a[0].size==4
        dst=i.reg_name(a[0].reg);assert dst!='esp'
        if op=='mov':state[dst]=value(i,a[1],state)
        elif op=='xchg':other=i.reg_name(a[1].reg);state[dst],state[other]=state[other],state[dst]
        elif op in ['add','sub']:state[dst]=g.plus(state[dst],g.times(value(i,a[1],state),-1 if op=='sub' else 1))
        elif op in ['inc','dec']:state[dst]=g.plus(state[dst],g.form(constant=-1 if op=='dec' else 1))
        elif op=='neg':state[dst]=g.times(state[dst],-1)
        elif op=='imul':assert len(a)==3 and a[2].type==2;state[dst]=g.times(value(i,a[1],state),a[2].imm)
        elif op in ['shl','sal']:assert a[1].type==2;state[dst]=g.times(state[dst],1<<(a[1].imm&31))
        elif op=='lea':
            m=a[1].mem;v=g.form(constant=m.disp)
            if m.base:v=g.plus(v,state[i.reg_name(m.base)])
            if m.index:v=g.plus(v,g.times(state[i.reg_name(m.index)],m.scale))
            state[dst]=v
        else:raise ValueError(op)
    return state

def decoded(raw,initial,z,cs):
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True;ins=list(md.disasm(raw,0));assert sum(i.size for i in ins)==len(raw) and ins[-1].mnemonic=='cmp'
    registers=dict(initial);flags={n:z.Bool('initial_'+n) for n in ['CF','PF','AF','ZF','SF','OF']}
    for i in ins:
        if i.mnemonic in ['inc','dec']:
            assert i.operands[0].type==1 and i.operands[0].size==4
            dst=g.GPRS.index(i.reg_name(i.operands[0].reg));carry=flags['CF']
            out=execute(bytes([0x83,(0xe8 if i.mnemonic=='dec' else 0xc0)+dst,1]),registers,z,cs,flags);out['flags']['CF']=carry
        else:out=execute(bytes(i.bytes),registers,z,cs,flags)
        registers,flags=out['regs'],out['flags']
    return dict(regs=registers,flags=flags)

def run(report_path,seconds=120):
    began=time.monotonic();pilot=json.loads(Path(report_path).read_text());source=Path(pilot['source']);raw=source.read_bytes();assert hashlib.sha256(raw).hexdigest()==pilot['sha256']
    z=dependency('z3');cs=dependency('capstone');gs,_=graphs(source);results=[];seen=set();model=hashlib.sha256(Path(__file__).read_bytes()+(R/'ssa_division_v57x.py').read_bytes()+(R/'portable_register_model_v57.py').read_bytes()).hexdigest()
    base_atoms=g.atoms
    def atoms(mutable,sources,multipliers,displacements):
        choices=base_atoms(mutable,sources,multipliers,displacements)
        # Same affine update as LEA, independently decoded INC/DEC flags below.
        for dst in mutable:
            for delta,opcode in [(1,0x40),(-1,0x48)]:choices.append(('lea',dst,dst,None,delta,bytes([opcode+g.GPRS.index(dst)])))
        # Fast level keeps the shortest encoding of each expression. Longer
        # encoding exploration remains a separate cost/size search obligation.
        shortest={}
        for atom in choices:
            key=atom[:-1]
            if key not in shortest or len(atom[-1])<len(shortest[key][-1]):shortest[key]=atom
        return list(shortest.values())
    g.atoms=atoms
    for graph in gs:
        if graph['mode']!=32:continue
        rows=[r for r in pilot['new_SSA_discoveries'] if r['width']==32 and r['segment']==graph['segment']]
        blocks,_=blocks_for(graph['ins'],graph['roots']);owners={i.address:(chunk,index) for chunk in blocks.values() for index,i in enumerate(chunk)}
        windows=[]
        for row in rows:
            if row['rva_or_segment_offset'] not in owners:continue
            chunk,index=owners[row['rva_or_segment_offset']]
            for start in range(max(0,index-2),index+1):
                for end in range(index,min(len(chunk),index+7)):
                    if chunk[end].mnemonic=='cmp':
                        seq=chunk[start:end+1]
                        if any(i.mnemonic not in ['mov','xchg','lea','add','sub','inc','dec','neg','shl','sal','imul','cmp'] or any(o.type==3 for o in i.operands) and i.mnemonic!='lea' or any(o.type==1 and o.size!=4 for o in i.operands) for i in seq):break
                        key=(seq[0].address,seq[-1].address,row['division_offset'])
                        if key not in seen:seen.add(key);windows.append((row,seq))
                        break
        meta,states=analyze(graph,32,targets=[seq[0].address for row,seq in windows])
        for row,seq in windows:
            if time.monotonic()-began>seconds:break
            state=states.get(seq[0].address);relation=state[1].get(row['division_offset']) if state else None
            if not meta['complete'] or not relation:continue
            if any(pc in graph['fixups'] for i in seq for pc in range(i.address,i.address+i.size)):continue
            qregs=[r for r,v in zip(g.GPRS,state[0]) if v==relation['q']];rregs=[r for r,v in zip(g.GPRS,state[0]) if v==relation['r']];nregs=[r for r,v in zip(g.GPRS,state[0]) if v==relation['dividend_low']]
            if not qregs or not rregs or not nregs or len(relation['divisor'] or ())!=1 or relation['divisor'][0][0]!='#':continue
            qreg,rreg=qregs[0],rregs[0];d=relation['divisor'][0][1];initial={r:g.form(r) for r in g.GPRS}
            if len({qreg,rreg,*nregs})!=2+len(nregs):continue
            for reg in qregs:initial[reg]=g.form(qreg)
            for reg in rregs:initial[reg]=g.form(rreg)
            for reg in nregs:initial[reg]=g.plus(g.times(g.form(qreg),d),g.form(rreg))
            try:goals=affine(seq[:-1],initial)
            except (ValueError,AssertionError,KeyError):continue
            old=b''.join(bytes(i.bytes) for i in seq);suffix=bytes(seq[-1].bytes);mutable=[r for r in g.GPRS if goals[r]!=initial[r]]
            if not mutable or 'esp' in mutable:continue
            sources=list(dict.fromkeys(mutable+qregs+rregs+nregs));alternatives=[];searches=[]
            entries={r:z.BitVec('entry_'+r,32) for r in g.GPRS};pre=z.And(*([entries[r]==entries[qreg] for r in qregs]+[entries[r]==entries[rreg] for r in rregs]+[entries[r]==entries[qreg]*d+entries[rreg] for r in nregs]))
            original=decoded(old,entries,z,cs)
            # Several sizes preserve compact as well as exact-size variants.
            # This grammar explores expressions, not a list of hand rewrites.
            for size in sorted(set([max(2,len(old)-len(suffix)-2),len(old)-len(suffix)])):
                if time.monotonic()-began>seconds:break
                search=g.synthesize({r:goals[r] for r in mutable},size,initial=initial,mutable=mutable,sources=sources,multipliers=[g.signed(d),g.signed((-d)&g.MASK)],displacements=[-1,1],max_depth=4,max_nodes=128000,beam=128)
                searches.append({k:v for k,v in search.items() if k!='candidates'})
                for candidate in search['candidates']:
                    new=bytes.fromhex(candidate['hex'])+suffix;after=decoded(new,entries,z,cs);difference=z.Or(*([original['regs'][r]!=after['regs'][r] for r in g.GPRS]+[original['flags'][f]!=after['flags'][f] for f in original['flags']]))
                    contract=dict(project=pilot['project'],source_sha256=pilot['sha256'],start=seq[0].address,before=old.hex(),after=new.hex(),model_sha256=model,mode=32,preconditions=pre.sexpr(),observables='All 256 GPR bits and six flags; no data memory in window',exceptions='Original DIV and #DE retained; indirect/fetch closure pending')
                    proof=prove(z,difference,contract,precondition=pre)
                    if proof['accepted_as_equivalence']:alternatives.append(dict(hex=new.hex(),bytes=len(new),bytes_saved=len(old)-len(new),exact_size=len(old)==len(new),operations=candidate['operations'],proof=proof,performance_measured=False))
            results.append(dict(project=pilot['project'],source=str(source),sha256=pilot['sha256'],RVA=seq[0].address,before=old.hex(),division=row['division_offset'],relation=relation,SSA=meta,alternatives=alternatives,searches=searches,
                data_memory_events=0,all_indirect_entries_certified=False,certified_free_bytes=0,integration_approved=False))
    g.atoms=base_atoms
    folder=O/'combined-synthesis';folder.mkdir(exist_ok=True);out=folder/(pilot['project']+'.json');out.write_text(json.dumps(dict(status='BOUNDED_SOURCE_RESEARCH_NOT_INTEGRATION',source=str(source),source_sha256=pilot['sha256'],model_sha256=model,windows=results,seconds=time.monotonic()-began,budget=seconds,global_optimum_proved=False),indent=2))
    print('COMBINED',pilot['project'],len(results),'windows',sum(len(r['alternatives']) for r in results),'proved alternatives',flush=True)
if __name__=='__main__':
    import sys
    run(sys.argv[1],int(sys.argv[2]) if len(sys.argv)>2 else 120)
