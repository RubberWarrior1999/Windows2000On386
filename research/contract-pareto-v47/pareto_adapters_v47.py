"""Versioned adapters; absent contracts are retained, never inferred equivalent."""
import copy
from fractions import Fraction
import contract_pareto_v47 as C

def contract(row,context=None):
    if row.get('contract'):return row['contract']
    if context and (row.get('reference') or row.get('proof',{}).get('approved')):
        return C.opaque(context['requirements'],context['universe'],verified=True)
    return {}

def estimated(rows,cpu,context=None):
    normalized=[]
    for n,row in enumerate(rows):
        value=row.get('estimated_cycles',{}).get(cpu)
        cost={} if value is None or context is None else dict(kind='estimated',CPU=cpu,model=context['model'],environment='static model only',workload=context['universe'],metric='estimated cycles',lower=value,upper=value,evidence=context['model'])
        normalized.append(dict(id=str(n),bytes=row['new_size'],contract=contract(row,context),cost=cost))
    keep={int(r['id']) for r in C.frontier(normalized)['front']}
    return [r for n,r in enumerate(rows) if n in keep]

def hybrid(options,cpu,measurements):
    measured=[];unmeasured=[];normalized=[]
    for row in options:
        if not row.get('accepted'):continue
        timing=measurements.get(row['new'],{}).get(cpu)
        if timing is None:unmeasured.append(row);continue
        if timing['source']!='calibrated-PIT-whole-window':raise ValueError('Whole-window calibrated PIT required')
        item=dict(row,measured=timing);measured.append(item)
        # The producer of measurements must explicitly identify comparability.
        signature=timing.get('comparability',{})
        cost=dict(signature,kind='measured',CPU=cpu,lower=timing['cost_low'],upper=timing['cost_high'],evidence=timing.get('evidence',timing['source']))
        normalized.append(dict(id=str(len(measured)-1),bytes=len(bytes.fromhex(row['new'])),contract=contract(row),cost=cost))
    result=C.frontier(normalized);keep={int(r['id']) for r in result['front']}
    return dict(cpu=cpu,frontier=[r for n,r in enumerate(measured) if n in keep],dominated=[r for n,r in enumerate(measured) if n not in keep],unmeasured=unmeasured,witnesses=result['witnesses'],metric='comparable measured intervals, size and SMT/explicit contract coverage',optimum_claim=False)

def points(rows,cost='cycles',tolerance=0):
    normalized=[]
    for n,row in enumerate(rows):
        signature=row.get('cost_contract',{})
        value=row.get(cost)
        # Tolerance widens uncertainty; it never licenses a slower replacement.
        measured=dict(signature,lower=value-tolerance,upper=value+tolerance) if value is not None else {}
        normalized.append(dict(id=str(n),bytes=row['bytes'],contract=contract(row),cost=measured))
    result=C.frontier(normalized);keep={int(r['id']) for r in result['front']}
    return [r for n,r in enumerate(rows) if n in keep]

def iterative(rows,original):
    result=original(rows);normalized=[]
    for n,row in enumerate(result['eligible']):
        timing=row['timing'];signature=timing.get('comparability',{})
        cost={}
        if timing.get('cycles_saved_upper_bound') is not None:
            cost=dict(signature,kind='measured',CPU=row['CPU'],lower=str(-Fraction(str(timing['cycles_saved_upper_bound']))),upper=str(-Fraction(str(timing['cycles_saved_lower_bound']))),evidence=timing.get('evidence'))
        universe={k:row.get(k) for k in ['system','module','source_sha256','function','choice_group','CPU']}
        resources={k:row.get(k) for k in ['certified_freed_bytes','growth_bytes','bytes_needed','allowed_slots','growth_allowed_slots','producers','generated_resources']}
        explicit=row.get('contract') or C.opaque(dict(functional=row['functional_contract'],resource_effects=resources),universe,verified=bool(row['functional_UNSAT']))
        normalized.append(dict(id=str(n),bytes=int(row.get('new_size',len(bytes.fromhex(row.get('new',''))))),contract=explicit,cost=cost))
    decision=C.frontier(normalized);keep={int(r['id']) for r in decision['front']}
    result['front']=[r for n,r in enumerate(result['eligible']) if n in keep]
    result['contract_dominance_witnesses']=decision['witnesses']
    result['uncomparable_costs_retained']=True
    return result

def install(module,context=None):
    """Patch only the supplied experimental module namespace, not its source."""
    changed=[]
    if hasattr(module,'measured_pareto'):
        import inspect
        original=module.measured_pareto;args=list(inspect.signature(original).parameters)
        if args==['options','cpu','measurements']:module.measured_pareto=hybrid
        elif args==['rows']:module.measured_pareto=lambda rows:iterative(rows,original)
        else:raise ValueError('Unrecognized measured Pareto API: '+repr(args))
        changed.append('measured_pareto')
    if hasattr(module,'pareto'):
        import inspect
        args=list(inspect.signature(module.pareto).parameters)
        if args[:2]==['rows','cpu']:
            module.pareto=lambda rows,cpu:estimated(rows,cpu,context)
        elif args[:2]==['points','cost']:module.pareto=points
        else:raise ValueError('Unrecognized Pareto API: '+repr(args))
        changed.append('pareto')
    if hasattr(module,'nondominated'):
        module.nondominated=lambda rows,tolerance:points(rows,tolerance=tolerance);changed.append('nondominated')
    if not changed:raise ValueError('No supported Pareto entry point')
    return changed
