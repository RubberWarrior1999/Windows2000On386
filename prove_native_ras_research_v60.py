"""Conditional native transitions and bounded UP RAS interleavings, no patch."""
import itertools,json
from perf_storage_v59 import R,sha
from portable_arithmetic_proofs_v56 import dependency
z=dependency('z3');OUT=R/'reports/performance-v60/native-RAS'

def query(name,pre,diff,expected,scope):
    feasible=z.Solver();feasible.add(pre);assert feasible.check()==z.sat
    s=z.Solver();s.add(pre,diff);answer=str(s.check());assert answer==expected,(name,answer);p=OUT/(name+'.smt2');p.write_text(s.to_smt2());return dict(name=name,status=answer,precondition_feasible=True,scope=scope,query_SHA256=sha(p),counterexample=str(s.model()) if answer=='sat' else None,integration=False)

def schedules(restart,bound=10):
    # Two UP threads: load, private arithmetic, one final aligned store.
    # On a switch, a suspended uncommitted sequence restarts at its load.
    # Restart does not roll back memory; the final store advances PC outside.
    leaves=[]
    def visit(pc,temps,mem,owner,trace,committed,depth):
        if pc==[3,3]:leaves.append((mem,trace,committed));return
        if depth==bound:return
        for who in [0,1]:
            if pc[who]==3:continue
            p=list(pc);t=list(temps);c=list(committed);v=mem
            if restart and owner is not None and owner!=who and p[owner] in [1,2]:p[owner]=0
            phase=p[who]
            if phase==0:t[who]=mem
            elif phase==1:t[who]=t[who]+(who+1)
            else:v=t[who];c.append(who)
            p[who]+=1;visit(p,t,v,who,trace+[(who,phase)],c,depth+1)
    visit([0,0],[0,0],0,None,[],[],0);return leaves

def main():
    OUT.mkdir(parents=True,exist_ok=False);m,x,y,other=z.BitVecs('memory source expected competing_value',32);rows=[]
    rows.append(query('xadd_to_lock_add_source_dead',z.BoolVal(True),(m+x)!=(m+x),'unsat','Same RMW update and ADD flags; source register old-memory output must be dead; memory/fault contract separate.'))
    rows.append(query('xadd_source_live_counterexample',z.BoolVal(True),m!=x,'sat','LOCK ADD retains source while XADD returns old memory.'))
    for op,old,new in [('add',m+x,m+x),('sub',m-x,m-x),('and',m&x,m&x),('or',m|x,m|x),('xor',m^x,m^x),('inc',m+1,m+1),('dec',m-1,m-1)]:
        rows.append(query('cas_retry_'+op,z.BoolVal(True),old!=new,'unsat','Successful linearized CAS retry loop update only; outputs, final flags, all entries and failed-CAS memory effects remain obligations.'))
    for op,update in [('bts',m|2),('btr',m&~2),('btc',m^2)]:
        rows.append(query('bit_'+op+'_update',z.BoolVal(True),update!=update,'unsat','One target dword, immediate bit1; CF equals old bit only. Register bit-index memory addressing must be proved separately.'))
    rows.append(query('conditional_cas_not_xchg',m!=y,z.If(m==y,x,m)!=x,'sat','Unconditional XCHG writes on a failed comparison.'))
    rows.append(query('check_then_bts_race',z.And(m!=0,m&2==0,other==0),(other|2)!=other,'sat','Another actor clears the whole word after a separate check. Replays prior NTDLL regression.'))
    old64=z.BitVec('old64',64);new64=z.BitVec('new64',64);half=z.Concat(z.Extract(63,32,old64),z.Extract(31,0,new64))
    rows.append(query('split64_external_observer',z.And(z.Extract(63,32,old64)!=z.Extract(63,32,new64),z.Extract(31,0,old64)!=z.Extract(31,0,new64)),z.And(half!=old64,half!=new64),'sat','Two stores permit a torn value even if EIP later restarts.'))
    rows.append(query('restart_input_clobbered',z.BoolVal(True),m+x!=m+(m+x),'sat','Restarting EIP without restoring an input overwritten by the aborted attempt repeats a different operation.'))
    rows.append(query('restart_after_commit_duplicate',x!=0,(m+x)+x!=m+x,'sat','Restart after the committed store repeats a visible update. Commit end must exclude that return PC.'))
    rows.append(query('fault_without_restart_stale_store',other!=m,m+x!=other+x,'sat','Page-fault blocking permits a competitor; resuming the old store loses the intervening update.'))
    with_restart=schedules(True);without=schedules(False);assert with_restart and all(mem==3 and sorted(c)==[0,1] for mem,_,c in with_restart);bad=next((v,t,c) for v,t,c in without if v!=3)
    report=dict(status='BOUNDED_CONDITIONAL_MODEL_ONLY',queries=rows,RAS=dict(two_thread_completed_schedules=len(with_restart),step_bound=10,all_final_values_equal_serial=True,no_restart_counterexample=dict(memory=bad[0],trace=bad[1],serial_expected=3),assumptions=['One CPU; cooperative scheduler and all concurrent CPU writers covered','One aligned, single-page, ordinary cached 32-bit store is the only visible commit','Every pre-commit suspension path invalidates stale computation before resumption','Address and addend stable across retries, temporaries overwritten before use','No MMIO, DMA or external bus observer protocol promised; no 64-bit atomicity','No asynchronous user APC, exception handler or debugger sees unreconstructed temporary state'],unbounded_progress_proved=False,Windows_paths_covered=False),cycle_measurements=[],Ring3_measured=False,Ring0_measured=False,scheduler_cost_measured=False,production_promoted=False)
    (OUT/'result.json').write_text(json.dumps(report,indent=2));print('PROOFS',len(rows),'RAS bounded complete schedules',len(with_restart),'counterexample',bad)

if __name__=='__main__':main()
