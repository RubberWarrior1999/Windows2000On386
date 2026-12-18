"""Standalone generic proofs/independent instruction tests; no patch approval."""
import argparse,gc,hashlib,json,random,struct
from pathlib import Path
from portable_arithmetic_proofs_v56 import dependency
import portable_div_xchg_v57 as g
from portable_register_model_v57 import execute as symbolic_execute
def run(output):
    z=dependency('z3');uc=dependency('unicorn');ux=__import__('unicorn.x86_const',fromlist=['*']);cs=dependency('capstone')
    output=Path(output);output.parent.mkdir(parents=True,exist_ok=True);proofdir=output.parent/'proofs';proofdir.mkdir(exist_ok=True);records=[]
    def check(name,expression,expected='unsat'):
        solver=z.Solver();solver.set(timeout=5000);solver.add(expression);result=str(solver.check());assert result==expected,(name,result)
        payload=solver.to_smt2().encode();digest=hashlib.sha256(payload).hexdigest();path=proofdir/(name+'-'+digest+'.smt2');path.write_bytes(payload)
        records.append(dict(name=name,result=result,query=str(path.resolve()),sha256=digest,witness=str(solver.model()) if result=='sat' else None))
    for width in [8,16,32]:
        for signed in [False,True]:
            d,q,r=[z.BitVec(name+str(width)+str(signed),width) for name in ['divisor','quotient','remainder']]
            extend=lambda v:z.SignExt(width,v) if signed else z.ZeroExt(width,v)
            n=extend(d)*extend(q)+extend(r);lo=z.Extract(width-1,0,n)
            # Exact ISA post-success contract. No division is removed; quotient
            # overflow and divisor-zero paths remain native #DE observations.
            for name,diff in [('product',lo-r!=d*q),('negative-product',r-lo!=-(d*q)),('residue',lo-d*q!=r),
                ('dividend',d*q+r!=lo),('double-width-product',n-extend(r)!=extend(d)*extend(q))]:
                check(('IDIV' if signed else 'DIV')+str(width)+'-'+name,diff)
            if signed:
                check('IDIV'+str(width)+'-zero-extension-is-wrong',z.And(r<0,n-z.ZeroExt(width,r)!=extend(d)*extend(q)),'sat')
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    ids={r:getattr(ux,'UC_X86_REG_'+r.upper()) for r in g.GPRS};rng=random.Random(5702);instruction_tests=0;division_tests=0;DE=0;engine_exclusions=[]
    def execute(raw,values,flags=0xed7):
        u=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_32);u.mem_map(0x10000,0x1000);u.mem_write(0x10000,raw)
        for reg,value in values.items():u.reg_write(ids[reg],value)
        u.reg_write(ux.UC_X86_REG_EFLAGS,flags);fault=[]
        hook=u.hook_add(uc.UC_HOOK_INTR,lambda cpu,vector,data:(fault.append(vector),cpu.emu_stop()))
        u.emu_start(0x10000,0x10000+len(raw),count=100)
        result=({reg:u.reg_read(rid) for reg,rid in ids.items()},u.reg_read(ux.UC_X86_REG_EFLAGS),fault)
        u.hook_del(hook);del u;gc.collect();return result
    # Both valid register-only XCHG encodings,16/32-bit operands, all register
    # pairs. ESP here is architectural-only: no memory/call/RET is executed.
    print('PORTABLE STAGE identities PASS',len(records),flush=True)
    for width in [16,32]:
        for a in g.GPRS:
            for b in g.GPRS:
                for raw in g.xchg_encodings(a,b,width=width):
                    values={r:rng.getrandbits(32) for r in g.GPRS};out,flags,fault=execute(raw,values)
                    mask=(1<<width)-1;expected=dict(values);expected[a]=(values[a]&~mask)|(values[b]&mask);expected[b]=(values[b]&~mask)|(values[a]&mask)
                    assert not fault and out==expected and flags==0xed7
                    instruction_tests+=1
    assert g.xchg_encodings('eax','eax')==[]
    print('PORTABLE STAGE XCHG PASS',instruction_tests,flush=True)
    # Test actual DIV/IDIV at all widths, including full double-width dividends
    # and negative remainders. Explicitly test #DE and aliasing AH as divisor.
    def mask(n,w):return n&((1<<w)-1)
    for width in [8,16,32]:
        for signed in [False,True]:
            print('PORTABLE STAGE division',width,signed,flush=True)
            for index in range(96):
                if signed:
                    bound=1<<(width-1);d=rng.randrange(-bound,bound) or -1;q=rng.randrange(-bound,bound)
                    rem=rng.randrange(abs(d));product=d*q;r=-rem if product<0 else rem;n=product+r
                else:
                    d=rng.randrange(1,1<<width);q=rng.randrange(1<<width);r=rng.randrange(d);n=d*q+r
                if index==0:d=0;n=1
                if index==1:d=1;n=1<<width
                if index==2 and signed:d=-1;n=-(1<<(2*width-1))
                if width==32 and signed and index==2:
                    engine_exclusions.append(dict(instruction='IDIV ECX',dividend='-2^63',divisor=-1,expected='native #DE: quotient2^63 cannot fit signed32',
                        reason='The pinned Unicorn engine exits the process on this input. Do not treat an engine crash as an instruction result or waive the original #DE path. Requires an independent target-engine regression.'))
                    continue
                values={name:rng.getrandbits(32) for name in g.GPRS};values['ecx']=(values['ecx']&~((1<<width)-1))|mask(d,width)
                if width==8:values['eax']=(values['eax']&0xffff0000)|mask(n,16)
                else:
                    values['eax']=(values['eax']&~((1<<width)-1))|mask(n,width)
                    values['edx']=(values['edx']&~((1<<width)-1))|mask(n>>width,width)
                blob=(b'\x66' if width==16 else b'')+bytes([0xf6 if width==8 else 0xf7,0xf9 if signed else 0xf1])
                out,flags,fault=execute(blob,values)
                if d:
                    qq=(abs(n)//abs(d))*(-1 if (n<0)!=(d<0) else 1) if signed else n//d
                    rr=n-d*qq;valid=-(1<<(width-1))<=qq<(1<<(width-1)) if signed else 0<=qq<(1<<width)
                else:valid=False
                if not valid:assert fault==[0] and out==values;DE+=1
                else:
                    assert not fault;expected=dict(values)
                    if width==8:expected['eax']=(values['eax']&0xffff0000)|mask(qq,8)|(mask(rr,8)<<8)
                    else:
                        mm=(1<<width)-1;expected['eax']=(values['eax']&~mm)|mask(qq,width);expected['edx']=(values['edx']&~mm)|mask(rr,width)
                    assert out==expected,(width,signed,n,d,qq,rr,out,expected)
                    assert mask(n,width)==mask(d*qq+rr,width)
                division_tests+=1
    values={r:rng.getrandbits(32) for r in g.GPRS};values['eax']=(values['eax']&0xffff0000)|0xffff
    out,_,fault=execute(bytes.fromhex('f6fc'),values);assert not fault and out['eax']==(values['eax']&0xffff0000)|1
    # Independent exact-size multi-output search, including a swapped-product
    # schedule. No source byte pattern or OS offset is supplied to the generator.
    initial={r:g.form(r) for r in g.GPRS};examples=[]
    for size in [1,2]:
        result=g.synthesize({'eax':g.form('ebx'),'ebx':g.form('eax')},size,mutable=['eax','ebx'],sources=['eax','ebx'],max_depth=2,max_nodes=20000)
        assert result['candidates'];examples.append(result)
    result=g.synthesize({'eax':g.form('ebx'),'ebx':g.form('ecx'),'ecx':g.form('eax')},2,
        mutable=['eax','ebx','ecx'],sources=['eax','ebx','ecx'],max_depth=2,max_nodes=30000);assert result['candidates'];examples.append(result)
    initial['esi']=g.plus(g.times(g.form('edi'),2),g.form(constant=-1))
    goals={'eax':g.times(g.form('edi'),28),'esi':g.plus(g.times(g.form('edi'),56),g.form(constant=-28))}
    result=g.synthesize(goals,8,initial=initial,mutable=['eax','esi'],sources=['eax','esi','edi'],multipliers=[28],displacements=[-28],max_depth=3,max_nodes=240000)
    assert result['candidates'],'Multiple-output exact-size synthesis must discover a useful XCHG schedule'
    assert any(sum(op['operation']=='imul' for op in row['operations'])==1 and any(op['operation']=='xchg' and len(bytes.fromhex(op['hex']))==1 for op in row['operations']) for row in result['candidates']), 'Do not prune the one-product, LEA and short-XCHG schedule'
    examples.append(result)
    generated=0;symbolic_inputs={r:z.BitVec('synthesis_input_'+r,32) for r in g.GPRS}
    for example in examples:
        for row in example['candidates']:
            raw=bytes.fromhex(row['hex']);assert len(raw)==example['exact_size_required']
            initial_symbolic=dict(symbolic_inputs)
            if example is examples[-1]:initial_symbolic['esi']=2*symbolic_inputs['edi']-1
            expected_symbolic={r:sum(c*symbolic_inputs[g.GPRS[j]] for j,c in enumerate(expr[:-1]))+z.BitVecVal(expr[-1],32) for r,expr in row['final_forms'].items()}
            suffix=bytes.fromhex('39c6') if example is examples[-1] else b''
            actual=symbolic_execute(raw+suffix,initial_symbolic,z,cs);spec=symbolic_execute(suffix,expected_symbolic,z,cs)
            assert not actual['undefined'] and not spec['undefined']
            diff=z.Or(*([actual['regs'][r]!=spec['regs'][r] for r in g.GPRS]+[actual['flags'][f]!=spec['flags'][f] for f in actual['flags']]))
            check('decoded-synthesis-'+str(len(records)),diff)
            for seed in range(32):
                values={r:rng.getrandbits(32) for r in g.GPRS}
                if example is examples[-1]:values['esi']=(2*values['edi']-1)&g.MASK
                out,_,fault=execute(raw,values);assert not fault
                expected={r:sum(c*values[g.GPRS[j]] for j,c in enumerate(expr[:-1]))+expr[-1] for r,expr in row['final_forms'].items()}
                assert out=={r:v&g.MASK for r,v in expected.items()};generated+=1
    old={r:g.form(r) for r in g.GPRS};new=dict(old);new['eax']=g.form('esi')
    event=dict(segment='SS',width=32,address='EBP-14h',operation='write',permissions='unchanged')
    safe=g.checkpoint_gate(old,new,['ebp'],['esi'],[(set(),{'eax'}),({'eax','esi'},set())],event,event,True);assert safe['passed']
    unsafe=g.checkpoint_gate(old,new,['eax'],['esi'],[(set(),{'eax'})],event,event,True);assert not unsafe['passed']
    changed=dict(event,width=16);assert not g.checkpoint_gate(old,new,['ebp'],['esi'],[(set(),{'eax'})],event,changed,True)['passed']
    memory=z.Array('original_memory',z.BitVecSort(32),z.BitVecSort(32));aa=z.BitVec('old_address',32);bb=z.BitVec('temporary_EAX_address',32);vv=z.BitVec('stored_word',32)
    check('restored-registers-do-not-save-memory',z.And(aa!=bb,(aa&3)==0,(bb&3)==0,z.Store(memory,aa,vv)!=z.Store(memory,bb,vv)),'sat')
    report=dict(status='PASS',SMT_queries=len(records),UNSAT=sum(x['result']=='unsat' for x in records),permanent_SAT=sum(x['result']=='sat' for x in records),proofs=records,
        actual_XCHG_encoding_executions=instruction_tests,actual_DIV_IDIV_executions=division_tests,divide_error_regressions=DE,engine_exclusions=engine_exclusions,
        AH_alias_IDIV_reads_original_divisor=True,generated_program_executions=generated,synthesis_examples=examples,memory_checkpoint_positive=safe,memory_checkpoint_negative=unsafe,
        full_register_containers_and_partial_writes_tested=True,undefined_DIV_flags_not_compared=True,source_offsets_inherited=False,CPU_costs_inherited=False,
        integration_permissions_transferred=False,diagnostic_exceptions_transferred=False,ISO_changes=0)
    output.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8');print('PORTABLE DIV/XCHG PASS',len(records),'SMT;',division_tests,'divisions;',instruction_tests,'encodings;',generated,'synthesized programs',flush=True)
    return report
if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--output',type=Path,required=True);args=parser.parse_args();run(args.output)
