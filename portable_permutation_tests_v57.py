"""Independent decoding, full-register proofs and memory-event regressions."""
import argparse,hashlib,json,random
from pathlib import Path
from portable_arithmetic_proofs_v56 import dependency
import portable_div_xchg_v57 as g
import portable_permutations_v57 as permutations
import portable_observers_v57 as observers

FAMILIES={
 'accumulator-cycle':dict(eax='ecx',ecx='edx',edx='eax'),
 'nonaccumulator-cycle':dict(ebx='ecx',ecx='edx',edx='ebx'),
 'disjoint-cycles':dict(eax='ebx',ebx='eax',ecx='edx',edx='ecx'),
 'four-cycle':dict(eax='ebx',ebx='ecx',ecx='edx',edx='eax')}

def run(output):
    z=dependency('z3');cs=dependency('capstone');uc=dependency('unicorn');ux=__import__('unicorn.x86_const',fromlist=['*'])
    output=Path(output);output.parent.mkdir(parents=True,exist_ok=True);proofs=output.parent/'permutation-proofs';proofs.mkdir(exist_ok=True)
    records=[];groups=[];executions=0;rng=random.Random(5719)
    initial={r:z.BitVec('in_'+r,32) for r in g.GPRS}
    def check(name,difference,expected='unsat'):
        solver=z.Solver();solver.set(timeout=10000);solver.add(difference);result=str(solver.check());assert result==expected,(name,result)
        blob=solver.to_smt2().encode();sha=hashlib.sha256(blob).hexdigest();path=proofs/(name+'-'+sha+'.smt2');path.write_bytes(blob)
        records.append(dict(name=name,result=result,query=str(path.resolve()),sha256=sha,witness=str(solver.model()) if result=='sat' else None))
    for mode in [16,32]:
        md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_16 if mode==16 else cs.CS_MODE_32);md.detail=True
        machine=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_16 if mode==16 else uc.UC_MODE_32);machine.mem_map(0x1000,0x1000)
        ids={r:getattr(ux,'UC_X86_REG_'+r.upper()) for r in g.GPRS}
        for width in [16,32]:
            for name,mapping in FAMILIES.items():
                result=permutations.generate(mapping,width,mode,'esi');diffs=[]
                size=min(c['bytes'] for c in result['candidates']);exact=permutations.generate(mapping,width,mode,'esi',exact_bytes=size)
                assert exact['candidates'] and all(c['bytes']==size for c in exact['candidates'])
                assert any(c['MOV'] and not c['XCHG'] for c in result['candidates'])
                assert any(c['XCHG'] and not c['MOV'] for c in result['candidates'])
                assert any(c['XCHG'] and c['MOV'] for c in result['candidates'])
                for candidate in result['candidates']:
                    raw=bytes.fromhex(candidate['hex']);decoded=list(md.disasm(raw,0x1000));assert sum(i.size for i in decoded)==len(raw)
                    regs=dict(initial)
                    def read(op):
                        alias=md.reg_name(op.reg);base='e'+alias if len(alias)==2 else alias
                        assert base in regs and op.size*8==width
                        return z.Extract(15,0,regs[base]) if width==16 else regs[base]
                    def write(op,value):
                        alias=md.reg_name(op.reg);base='e'+alias if len(alias)==2 else alias
                        regs[base]=z.Concat(z.Extract(31,16,regs[base]),value) if width==16 else value
                    for i in decoded:
                        assert i.mnemonic in ['mov','xchg'] and all(o.type==1 for o in i.operands)
                        a,b=i.operands;aa,bb=read(a),read(b);write(a,bb)
                        if i.mnemonic=='xchg':write(b,aa)
                    for reg,mask in candidate['liveout_masks'].items():
                        expected=initial[mapping.get(reg,reg)]
                        if width==16:expected=z.Concat(z.Extract(31,16,initial[reg]),z.Extract(15,0,expected))
                        diffs.append(z.simplify((regs[reg]&mask)!=(expected&mask)))
                    values={r:rng.getrandbits(32) for r in g.GPRS};machine.mem_write(0x1000,raw)
                    for r,v in values.items():machine.reg_write(ids[r],v)
                    machine.reg_write(ux.UC_X86_REG_EFLAGS,0xad7);machine.emu_start(0x1000,0x1000+len(raw),count=100)
                    assert machine.reg_read(ux.UC_X86_REG_EFLAGS)==0xad7
                    for r,mask in candidate['liveout_masks'].items():
                        value=values[mapping.get(r,r)]
                        if width==16:value=(values[r]&0xffff0000)|(value&0xffff)
                        assert machine.reg_read(ids[r])&mask==value&mask,(name,mode,width,candidate['hex'],r)
                    executions+=1
                check(name+'-USE'+str(mode)+'-operand'+str(width),z.Or(*diffs))
                groups.append(dict(family=name,mode=mode,width=width,cycles=result['cycles'],candidates=len(result['candidates'])))
        del machine
    masks={r:0xffffffff for r in g.GPRS}
    store=dict(operation='write',base='eax',source='edx',width=32)
    swap=dict(operation='xchg',destination='eax',source='ebx')
    # Same final GPRs does not imply the same write address or fault context.
    a=observers.trace([store],z,initial=initial);b=observers.trace([swap,store,swap],z,initial=initial)
    check('EAX-restored-but-write-address-changed',observers.differences(a,b,z),'sat')
    check('EAX-final-registers-alone-miss-the-bug',z.Or(*[a['registers'][r]!=b['registers'][r] for r in g.GPRS]))
    read=dict(operation='read',base='eax',destination='edi',width=16)
    check('EAX-restored-but-read-address-changed',observers.differences(observers.trace([read],z,initial=initial),observers.trace([swap,read,swap],z,initial=initial),z),'sat')
    # Every event is checked: restoring EAX at the first access cannot hide a
    # changed effective address at a later access.
    check('second-memory-event-cannot-be-skipped',observers.differences(observers.trace([store,read],z,initial=initial),observers.trace([store,swap,read,swap],z,initial=initial),z),'sat')
    ss=dict(store,segment='SS');check('segment-change-is-observable',observers.differences(a,observers.trace([ss],z,initial=initial),z),'sat')
    narrow=dict(store,address_bits=16);check('address-width-wrap-is-observable',observers.differences(a,observers.trace([narrow],z,initial=initial),z),'sat')
    # A memory operation independent of EAX can still observe its live value
    # in the fault context. Only a demonstrated dead register may be masked.
    independent=dict(store,base='edi');aa=observers.trace([independent],z,initial=initial);bb=observers.trace([swap,independent,swap],z,initial=initial)
    check('same-memory-address-but-live-fault-context-changed',observers.differences(aa,bb,z),'sat')
    dead=dict(masks,eax=0,ebx=0);safe=dict(independent,live_masks=dead)
    check('dead-temporaries-safe-at-independent-store',observers.differences(observers.trace([safe],z,initial=initial),observers.trace([swap,safe,swap],z,initial=initial),z))
    result=dict(status='PASS',groups=groups,decoded_program_executions=executions,SMT=records,USE16_and_USE32=True,
        full_register_containers=True,all_memory_events_checked=True,memory_permissions_fault_retry_and_concurrency_require_target_tests=True,
        CPU_costs_imported=False,other_project_integration_approved=False)
    output.write_text(json.dumps(result,indent=2),encoding='utf-8');print('PERMUTATIONS PASS',executions,'decoded executions;',len(records),'SMT queries',flush=True)
if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--output',required=True);run(parser.parse_args().output)
