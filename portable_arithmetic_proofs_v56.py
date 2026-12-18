"""Project-neutral proofs for double-width lowering and constant folding.

Run this file with --output PATH. Requires the local Z3 package; no networking,
binary rewriting, media creation or emulator process is performed.
"""
import argparse,hashlib,json,sys
from pathlib import Path

def dependency(name):
    try:return __import__(name)
    except ImportError:
        here=Path(__file__).resolve().parent
        for ancestor in [here,*here.parents]:
            for relative in ['tools/python','nt4-386-audit/tools/python','xp486-cpuid/tools/python','486-optimization-lab/tools/python']:
                candidate=ancestor/relative
                if candidate.is_dir() and str(candidate) not in sys.path:sys.path.insert(0,str(candidate))
        return __import__(name)

def run(out):
    z=dependency('z3');out=Path(out);out.parent.mkdir(parents=True,exist_ok=True);proofdir=out.parent/'proofs';proofdir.mkdir(exist_ok=True)
    reports=[]
    def check(name,difference,expect='unsat',precondition=None):
        solver=z.Solver();solver.set(timeout=3000)
        if precondition is not None:
            solver.add(precondition);assert solver.check()==z.sat
        solver.add(difference);result=str(solver.check());assert result==expect,(name,result)
        data=solver.to_smt2().encode();path=proofdir/(name+'-'+hashlib.sha256(data).hexdigest()+'.smt2');path.write_bytes(data)
        reports.append(dict(name=name,result=result,query=str(path),sha256=hashlib.sha256(data).hexdigest(),
            witness={str(key):str(solver.model()[key]) for key in solver.model().decls()} if result=='sat' else None))
    for width in [8,16,32]:
        x=z.BitVec('x_'+str(width),width)
        for signed in [False,True]:
            for count in sorted({1,2,3,width-1}):
                extend=z.SignExt if signed else z.ZeroExt
                original=extend(width,x)*z.BitVecVal(1<<count,2*width)
                hi=x>>(width-count) if signed else z.LShR(x,width-count)
                alternative=z.Concat(hi,x<<count)
                check('wide'+str(width)+'-'+str(signed)+'-shift'+str(count),original!=alternative)
                if width==16:
                    eax,edx=z.BitVecs('full_eax full_edx',32)
                    old_lo=z.Concat(z.Extract(31,16,eax),z.Extract(15,0,original))
                    new_lo=z.Concat(z.Extract(31,16,eax),z.Extract(15,0,alternative))
                    old_hi=z.Concat(z.Extract(31,16,edx),z.Extract(31,16,original))
                    new_hi=z.Concat(z.Extract(31,16,edx),z.Extract(31,16,alternative))
                    check('partial-container16-'+str(signed)+'-'+str(count),z.Or(old_lo!=new_lo,old_hi!=new_hi))
    x=z.BitVec('AH_alias_source_EAX',32);product=z.ZeroExt(8,z.Extract(7,0,x))*z.ZeroExt(8,z.Extract(15,8,x))
    axwrite=z.Concat(z.Extract(31,16,x),product)
    check('MUL-AH-upper-EAX-preserved',z.Or(z.Extract(31,16,axwrite)!=z.Extract(31,16,x),z.Extract(15,0,axwrite)!=product))
    def flags(a,b):
        r=a-b;bits=a.size();parity=z.BoolVal(False)
        for n in range(8):parity=z.Xor(parity,z.Extract(n,n,r)==1)
        return [z.ULT(a,b),z.Not(parity),z.Extract(4,4,a^b^r)==1,r==0,z.Extract(bits-1,bits-1,r)==1,
            z.And(z.Extract(bits-1,bits-1,a)!=z.Extract(bits-1,bits-1,b),z.Extract(bits-1,bits-1,a)!=z.Extract(bits-1,bits-1,r))]
    ecx=z.BitVec('interior_ECX',32);old=z.ZeroExt(32,z.BitVecVal(0x417a000,32))*z.ZeroExt(32,ecx)
    lo,hi=z.Extract(31,0,old),z.Extract(63,32,old);newlo=z.BitVecVal(0xfe7a000,32);newhi=ecx-127
    equivalent=z.And(lo==newlo,hi==newhi,*[a==b for a,b in zip(flags(hi,z.BitVecVal(2,32)),flags(newhi,newhi))])
    check('constant129-conditional-all-final-flags',z.Not(equivalent),precondition=ecx==129)
    check('constant129-condition-necessary',z.And(equivalent,ecx!=129))
    check('interior-entry-counterexample',z.Not(equivalent),expect='sat',precondition=ecx==0)
    # Fault-sensitive probes are not equivalent to their predicted arithmetic:
    # a detected bad result must not be changed to an unconditional success.
    faulty_lo=z.BitVec('observed_MUL_low',32);faulty_hi=z.BitVec('observed_MUL_high',32)
    old_failure=z.Or(faulty_lo!=0xfe7a000,faulty_hi!=2)
    check('hardware-diagnostic-folding-rejected',old_failure!=z.BoolVal(False),expect='sat',precondition=faulty_hi!=2)
    report=dict(status='PASS',project=str(Path.cwd()),solver=z.get_version_string(),
        proofs=len(reports),UNSAT=sum(r['result']=='unsat' for r in reports),permanent_counterexamples=sum(r['result']=='sat' for r in reports),results=reports,
        widths=[8,16,32,64],high_source_bits_unrestricted=True,partial_registers_preserved=True,
        CPU_diagnostics_excluded=True,scope='ISA/research-method transfer only; no target-site, address, memory, atomicity, debugger, exception or Windows stability approval',
        CPU_costs_transferable=False,site_offsets_transferable=False,ISO_changes=0,production_promoted=False)
    out.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8');print('PORTABLE ARITHMETIC PASS',len(reports),Path.cwd(),flush=True)
    return report

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,default=Path(__file__).with_name('validation.json'))
    run(parser.parse_args().output)
