"""Reproducible register-lane synthesis and non-vacuous stack-contract review.

No guest disks, production binaries, or ISO writes. Results have independent
versioning from the performance-v63 project work.
"""
import copy
import hashlib
import json
import sys
import time
from pathlib import Path
from active_helpers_v58 import R, dependency
from stack_contracts_v62 import regression_problems

SHARED = R.parent / 'superopt-shared-ssa-v61'
sys.path.insert(0, str(SHARED))
import flag_grammar as G
import lane_permutation_search as L
import permutation_grammar as P
import stack_liveness as S

OUT = R / 'reports/atomic-contracts-v61/DXTMSFT/lane-research-v63'


def save(name, value):
    path = OUT / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2), encoding='utf-8')


def sequence(items, mode):
    return [min(P.encodings(op, a, b, mode), key=lambda x:(len(x['hex']),x['hex'])) for op,a,b in items]


def symbolic(raw, mode, z, cs):
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_16 if mode==16 else cs.CS_MODE_32)
    decoder.detail = True
    decoded = list(decoder.disasm(bytes.fromhex(raw),0))
    assert sum(i.size for i in decoded)*2 == len(raw)
    state = G.initial(z)
    for ins in decoded:
        assert ins.mnemonic in ('mov','xchg')
        assert all(op.type==cs.x86.X86_OP_REG for op in ins.operands)
        state = G.step(state,ins,z,cs)
    return state


def proof(name, condition, z, expected='unsat'):
    solver=z.Solver();solver.set(timeout=5000);solver.add(condition)
    text=solver.to_smt2();digest=hashlib.sha256(text.encode()).hexdigest()
    path=OUT/'SMT'/f'{digest}.smt2';path.parent.mkdir(exist_ok=True);path.write_text(text,encoding='utf-8',newline='\n')
    result=str(solver.check());assert result==expected,(name,result)
    return dict(name=name,status=result,query=str(path),sha256=digest,
                counterexample=str(solver.model()) if result=='sat' else None)


def check_stack(z):
    problems=regression_problems()
    p=copy.deepcopy(problems[0][1]);p['precondition']=['and',['eq','esp',0],['ne','esp',0]]
    problems.append(('contradictory-entry-domain',p,False,'No vacuous approval'))
    p=copy.deepcopy(problems[0][1]);p['paths']=[]
    problems.append(('no-paths',p,False,'No inferred CFG coverage'))
    p=copy.deepcopy(problems[0][1]);p['observer_evidence']['alias_closure']['identity']=dict(p['identity'],CPU='different')
    problems.append(('wrong-CPU-evidence',p,False,'Evidence is context bound'))
    p=copy.deepcopy(problems[0][1]);p['paths'][0]['events'][0]['condition']=['eq','branch',0]
    problems.append(('conditional-overwrite-uncovered',p,False,'Overwrite must occur on every relevant path'))
    p=copy.deepcopy(problems[0][1]);p['paths'][0]['events'][0]['width']=2
    second=copy.deepcopy(p['paths'][0]['events'][0]);second['address']={'add':['esp',-2]}
    p['paths'][0]['events'].append(second)
    problems.append(('two-halfword-overwrites',p,True,'Partial writes jointly cover all bytes'))
    p=copy.deepcopy(problems[0][1]);p['paths'].append(dict(condition=['and',['eq','branch',0],['ne','branch',0]],events=[dict(kind='read',address='esp',width=4)]))
    problems.append(('unreachable-extra-path',p,True,'Reachable entry plus individually impossible path'))
    rows=[]
    for name, problem, expected, reason in problems:
        result=S.analyze(problem,z)
        assert result['functional_contract_ready']==expected,(name,result)
        rows.append(dict(name=name,reason=reason,problem=problem,result=result))
    old=json.loads((OUT.parent/'stack-liveness-v62.json').read_text())
    actual=S.analyze(old['actual_problem'],z)
    assert actual['source_path_analysis_passed'] and not actual['functional_contract_ready']
    save('stack-review.json',dict(regressions_passed=len(rows),regressions=rows,actual_DXT=actual,
        historical_actual_problem_reused=True,local_no_certificate=True,
        fixed='UNSAT or UNKNOWN entry conditions cannot establish an applicable functional contract'))
    return len(rows)


def main():
    OUT.mkdir(parents=True,exist_ok=True)
    z=dependency('z3');cs=dependency('capstone');started=time.perf_counter()
    count=check_stack(z)
    print('Stack regressions:',count,flush=True)
    cases=[]
    for label,a,b,t in [('full','eax','ecx','edx'),('word','ax','cx','dx'),('low','al','cl','dl'),('high-low','al','ah','dl')]:
        cases.append((label,[('mov',t,a),('mov',a,b),('mov',b,t)],
                      [('xchg',a,b),('mov',t,b)]))
    cases.extend([
        ('partial-temporary-overwritten',[('mov','dx','ax'),('xchg','al','cl'),('mov','dx','ax')],
         [('xchg','al','cl'),('mov','dx','ax')]),
        ('partial-temporary-upper-half-live',[('mov','dx','ax'),('mov','al','cl'),('mov','cl','dl')],
         [('mov','dx','ax'),('mov','al','cl'),('mov','cl','dl')]),
    ])
    rows=[];proved=0
    for mode in (16,32):
        for name,original_items,seed_items in cases:
            original=sequence(original_items,mode);seed=sequence(seed_items,mode)
            prior_path=OUT/f'{mode}-{name}.json'
            previous=json.loads(prior_path.read_text()) if prior_path.exists() else None
            seeds=[seed]+[row['instructions'] for row in previous['candidates']] if previous else [seed]
            registers=sorted({name for op,a,b in original_items+seed_items for name in (a,b)})
            # Include overlapping lanes, not just the widths of the original.
            full={G.ALIASES[name][0] for name in registers}
            registers=sorted(name for name,(reg,width,shift) in G.ALIASES.items() if reg in full)
            result=L.search(original,registers,mode,seeds=seeds)
            expected=symbolic(''.join(op['hex'] for op in original),mode,z,cs)
            for candidate in result['candidates']:
                actual=symbolic(candidate['hex'],mode,z,cs)
                candidate['proof']=proof(f'{mode}-{name}-{candidate["hex"]}',G.different(expected,actual,z),z)
                proved+=1
            result.update(name=name,original=original,original_bytes=sum(len(op['hex'])//2 for op in original),
                prior_alternatives_preserved=len(previous['candidates']) if previous else 0,
                best_size=min(c['bytes'] for c in result['candidates']),
                frequency=None,source_context='synthetic grammar regression; not a Windows RVA',
                all_full_GPR_and_model_flags_proved=True,certified_free_bytes=0)
            save(f'{mode}-{name}.json',result)
            rows.append({key:result[key] for key in ['name','mode','original_bytes','best_size','metrics','state_budget_exhausted','prior_alternatives_preserved']})
            print('Synthesis',mode,name,result['original_bytes'],'->',result['best_size'],'bytes;',len(result['candidates']),'UNSAT',flush=True)
    # Explicitly keep tempting but invalid partial-register substitutions.
    bad=[]
    for mode in (16,32):
        for label,old,new in [
            ('word-is-not-dword-swap',[('xchg','ax','cx')],[('xchg','eax','ecx')]),
            ('live-upper-temporary',[('mov','dx','ax'),('mov','al','cl'),('mov','cl','dl')],[('xchg','al','cl'),('mov','dl','cl')]),
        ]:
            a=symbolic(''.join(x['hex'] for x in sequence(old,mode)),mode,z,cs)
            b=symbolic(''.join(x['hex'] for x in sequence(new,mode)),mode,z,cs)
            bad.append(proof(f'{mode}-{label}',G.different(a,b,z),z,'sat'))
    save('rejected-regressions.json',bad)
    sources={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in [Path(__file__),SHARED/'lane_permutation_search.py',SHARED/'stack_liveness.py',SHARED/'flag_grammar.py',SHARED/'permutation_grammar.py']}
    save('summary.json',dict(stack_regressions=count,SMT_equivalences=proved,rejected_regressions=len(bad),rows=rows,
        seconds=time.perf_counter()-started,sources=sources,ISO_or_disk_modified=False,certified_bytes=0,
        Windows_frequency_measurements_added=0,PIT_measurements_added=0,
        previous_70_measured_seeds_untouched=True,global_optimality_claim=False))


if __name__=='__main__':main()
