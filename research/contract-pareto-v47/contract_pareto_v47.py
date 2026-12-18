"""Conservative Pareto dominance with comparable costs and contract coverage.

This checks implications between *independently proved* contracts. It does not
prove that an instruction sequence implements its advertised contract.
"""
from fractions import Fraction
from functools import lru_cache
import hashlib, json
import z3 as z

POLICY='contracts-v47-1'
SIDES=('registers','flags','memory_exceptions','atomicity','ordering','stack','privilege','debug','layout','resources')

def canonical(x):return json.dumps(x,sort_keys=True,separators=(',',':'))
def fingerprint(x):return hashlib.sha256(canonical(x).encode()).hexdigest()

def expression(node,variables):
    if type(node) is bool:return z.BoolVal(node)
    if not isinstance(node,list) or not node:raise ValueError('Invalid contract AST')
    op,*args=node
    if op=='var':return variables[args[0]]
    if op=='bv':
        if len(args)!=2 or type(args[0]) is not int or type(args[1]) is not int or not 1<=args[1]<=128:raise ValueError('Invalid bitvector constant')
        return z.BitVecVal(args[0],args[1])
    if op=='extract' and len(args)==3:
        hi,lo,value=args
        if type(hi) is not int or type(lo) is not int:raise ValueError('Invalid extract indices')
        return z.Extract(hi,lo,expression(value,variables))
    if op in ('zext','sext') and len(args)==2:
        if type(args[0]) is not int or not 0<=args[0]<=128:raise ValueError('Invalid extension width')
        return (z.ZeroExt if op=='zext' else z.SignExt)(args[0],expression(args[1],variables))
    values=[expression(a,variables) for a in args]
    binary={'eq':lambda a,b:a==b,'ne':lambda a,b:a!=b,'add':lambda a,b:a+b,'sub':lambda a,b:a-b,'mul':lambda a,b:a*b,'band':lambda a,b:a&b,'bor':lambda a,b:a|b,'bxor':lambda a,b:a^b,'shl':lambda a,b:a<<b,'lshr':z.LShR,'ashr':lambda a,b:a>>b,'ult':z.ULT,'ule':z.ULE,'ugt':z.UGT,'uge':z.UGE,'slt':lambda a,b:a<b,'sle':lambda a,b:a<=b}
    if op in binary and len(values)==2:return binary[op](*values)
    if op=='not' and len(values)==1:return z.Not(values[0])
    if op=='bnot' and len(values)==1:return ~values[0]
    if op=='neg' and len(values)==1:return -values[0]
    if op=='and':return z.And(*values)
    if op=='or':return z.Or(*values)
    if op=='ite' and len(values)==3:return z.If(*values)
    if op=='concat' and len(values)>=2:return z.Concat(*values)
    raise ValueError('Unsupported contract AST operation '+str(op))

def query(condition,timeout):
    solver=z.Solver();solver.set(timeout=timeout);solver.add(condition);result=solver.check()
    return dict(status=str(result),query_sha256=hashlib.sha256(solver.to_smt2().encode()).hexdigest(),counterexample=str(solver.model()) if result==z.sat else None)

@lru_cache(maxsize=16384)
def _covers(a_text,b_text,timeout):
    a,b=json.loads(a_text),json.loads(b_text)
    if a.get('verified') is not True or b.get('verified') is not True:return dict(covers=False,reason='implementation contract not independently proved')
    if not a.get('universe') or a.get('universe')!=b.get('universe'):return dict(covers=False,reason='different or missing semantic universe')
    if a.get('schema')=='opaque-v1' and b.get('schema')=='opaque-v1':
        equal=a==b and bool(a.get('requirements'))
        return dict(covers=equal,reason='identical explicit opaque contract' if equal else 'opaque contracts incomparable; no logical implication inferred')
    if a.get('schema')!='bv-v1' or b.get('schema')!='bv-v1':return dict(covers=False,reason='unsupported contract schema')
    if a.get('inputs')!=b.get('inputs') or a.get('outputs')!=b.get('outputs'):return dict(covers=False,reason='different variable bindings')
    if any(k not in a.get('side_conditions',{}) or k not in b.get('side_conditions',{}) for k in SIDES):return dict(covers=False,reason='missing memory/flags/atomicity/observation guarantees')
    if a['side_conditions']!=b['side_conditions']:return dict(covers=False,reason='side guarantees incomparable')
    try:
        inputs=a['inputs'];outputs=a['outputs']
        if set(inputs)&set(outputs):raise ValueError('Input and output names alias')
        widths=dict(inputs,**outputs)
        if not all(type(w) is int and 1<=w<=128 for w in widths.values()):raise ValueError('Invalid bitvector width')
        variables={n:z.BitVec(n,w) for n,w in widths.items()}
        before={n:variables[n] for n in inputs}
        ap=expression(a['precondition'],before);bp=expression(b['precondition'],before)
        aq=expression(a['postcondition'],variables);bq=expression(b['postcondition'],variables)
        if not all(z.is_bool(x) for x in [ap,bp,aq,bq]):raise ValueError('Predicate is not Boolean')
        reachable_a=query(ap,timeout);reachable_b=query(bp,timeout)
        if reachable_a['status']!='sat' or reachable_b['status']!='sat':return dict(covers=False,reason='unreachable or unresolved domain',reachability=[reachable_a,reachable_b])
        out_vars=[variables[n] for n in outputs]
        total_a=query(z.And(ap,z.Not(z.Exists(out_vars,aq) if out_vars else aq)),timeout)
        total_b=query(z.And(bp,z.Not(z.Exists(out_vars,bq) if out_vars else bq)),timeout)
        if total_a['status']!='unsat' or total_b['status']!='unsat':return dict(covers=False,reason='inconsistent or unresolved guarantee domain',totality=[total_a,total_b])
        # A must apply to EVERY B input; reversing this implication is unsound.
        domain=query(z.And(bp,z.Not(ap)),timeout)
        if domain['status']!='unsat':return dict(covers=False,reason='B precondition does not imply A precondition',domain=domain)
        guarantee=query(z.And(bp,aq,z.Not(bq)),timeout)
        return dict(covers=guarantee['status']=='unsat',reason='B.pre => A.pre and (B.pre & A.post) => B.post' if guarantee['status']=='unsat' else 'A guarantee does not cover B',domain=domain,guarantee=guarantee)
    except (KeyError,TypeError,ValueError,z.Z3Exception) as exc:return dict(covers=False,reason='invalid contract: '+str(exc))

def covers(a,b,timeout=1000):return _covers(canonical(a),canonical(b),timeout)

def dominance(a,b,timeout=1000):
    """A's conservative cost interval and guarantees must cover B's domain."""
    ac,bc=a.get('cost',{}),b.get('cost',{})
    keys=('kind','CPU','model','environment','workload','metric')
    if any(k not in ac or k not in bc or not ac[k] or not bc[k] or ac[k]!=bc[k] for k in keys):return dict(dominates=False,reason='costs incomparable')
    if ac['kind'] not in ('measured','estimated') or not ac.get('evidence') or not bc.get('evidence'):return dict(dominates=False,reason='missing cost evidence')
    try:
        alo,ahi,blo,bhi=[Fraction(str(v)) for v in [ac['lower'],ac['upper'],bc['lower'],bc['upper']]]
        if alo>ahi or blo>bhi or type(a['bytes']) is not int or type(b['bytes']) is not int or min(a['bytes'],b['bytes'])<0:raise ValueError('invalid cost/size')
    except (KeyError,TypeError,ValueError,ZeroDivisionError):return dict(dominates=False,reason='invalid cost interval or size')
    if not (ahi<=blo and a['bytes']<=b['bytes'] and (ahi<blo or a['bytes']<b['bytes'])):return dict(dominates=False,reason='no conservative cost/size dominance')
    coverage=covers(a.get('contract',{}),b.get('contract',{}),timeout)
    return dict(dominates=coverage['covers'],reason=coverage['reason'],coverage=coverage)

def frontier(rows,timeout=1000):
    ids=[r['id'] for r in rows]
    if len(set(ids))!=len(ids):raise ValueError('Duplicate Pareto candidate identifiers')
    front=[];dominated=[];witnesses=[]
    for row in rows:
        witness=None
        for other in rows:
            if other is row:continue
            decision=dominance(other,row,timeout)
            if decision['dominates']:witness=dict(dominator=other['id'],dominated=row['id'],decision=decision);break
        if witness:dominated.append(row);witnesses.append(witness)
        else:front.append(row)
    return dict(front=front,dominated=dominated,witnesses=witnesses,policy=POLICY,unknown_contracts_preserved=True,implementation_proofs_inferred=False)

def opaque(requirements,universe,verified=False):
    return dict(schema='opaque-v1',universe=universe,requirements=requirements,verified=verified)
