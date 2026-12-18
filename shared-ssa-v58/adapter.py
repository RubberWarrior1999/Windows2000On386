from pathlib import Path
import hashlib,json,sys
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]/'superopt-shared-ssa-v58'
def verify():
    manifest=json.loads((HERE/'manifest.json').read_text())
    for name,digest in manifest['sources'].items():
        if hashlib.sha256((ROOT/name).read_bytes()).hexdigest()!=digest:raise ValueError('Shared SSA changed; revalidation required')
    return manifest
def engine():
    verify();sys.path.insert(0,str(ROOT));import temporary_ssa;return temporary_ssa
def synthesize(goals,lengths,contract,**budget):
    manifest=verify()
    if contract.get('project')!=manifest['project']:raise ValueError('Foreign project contract')
    if contract.get('code_bits')!=32:raise ValueError('This encoding grammar is USE32; partial-container SSA is also available for USE16')
    if not contract.get('CPU') or not contract.get('observables') or not contract.get('exceptions'):raise ValueError('Independent CPU/observation/exception contract required')
    core=engine();import encoding_grammar
    result=core.combined_proposals(encoding_grammar,goals,lengths,**budget)
    return dict(result,local_contract=contract,proof_required=True,integration_approved=False)
