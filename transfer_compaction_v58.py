"""Additive generic tools only. No offsets, images, measurements or certificates."""
import hashlib,importlib.util,json
from pathlib import Path
from recover_windows_v57x import R
from investigate_boot_v58 import OUT
from portable_arithmetic_proofs_v56 import dependency
PROJECTS=['nt4-386-audit','xp386-port','xp486-cpuid','server2003-helper-closure-v29','win98fe-386-audit','win98se-386-audit','winme-386-audit']
ADAPTER='''import hashlib,json,importlib.util
from pathlib import Path
HERE=Path(__file__).resolve().parent
def engine(contract):
    manifest=json.loads((HERE/'manifest.json').read_text())
    if contract.get('project')!=manifest['project']:raise ValueError('Foreign project')
    if len(contract.get('image_sha256',''))!=64 or not contract.get('CPU') or not contract.get('observables') or not contract.get('exceptions'):raise ValueError('Local image/CPU/observables/exception contract required')
    if contract.get('bits') not in (16,32):raise ValueError('Only USE16/USE32')
    for name,expected in manifest['sources'].items():
        if hashlib.sha256((HERE/name).read_bytes()).hexdigest()!=expected:raise ValueError('Source changed; revalidation required')
    modules={}
    for name in ['portable_compaction_v58','closure_allocation','helper_dependencies']:
        spec=importlib.util.spec_from_file_location(name,HERE/(name+'.py'));m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);modules[name]=m
    return modules
'''
def main():
    sources={p.name:p.read_bytes() for p in [R/'portable_compaction_v58.py',R.parent/'superopt-shared-ssa-v58/closure_allocation.py',R.parent/'superopt-shared-ssa-v58/helper_dependencies.py']};hashes={k:hashlib.sha256(v).hexdigest() for k,v in sources.items()};rows=[]
    cs=dependency('capstone');z=dependency('z3')
    for project in PROJECTS:
        root=R.parent/project/'portable-compaction-v58';root.mkdir(exist_ok=False)
        for name,raw in sources.items():(root/name).write_bytes(raw)
        (root/'adapter.py').write_text(ADAPTER)
        (root/'manifest.json').write_text(json.dumps(dict(project=project,sources=hashes,offsets_transferred=False,costs_transferred=False,certificates_transferred=False,production_integrated=False),indent=2))
        (root/'README.txt').write_text('Compactación genérica experimental v58. El adaptador exige identidad local de proyecto, imagen, CPU, observables y excepciones. compact() recalcula referencias declaradas, no demuestra que se hayan descubierto todas. PE32 HIGHLOW se reconstruye por páginas; la capacidad de la sección se valida localmente. USE16 sin saltos es compatible; los segmentos, fixups NE/LE y saltos USE16 necesitan adaptadores adicionales. El selector recibe espacio potencial sin certificado. No habilitarlo como espacio libre por pasar estas pruebas. No se trasladan binarios, offsets, mediciones ni permisos de integración.\n',encoding='utf-8')
        spec=importlib.util.spec_from_file_location('adapter_'+project.replace('-','_'),root/'adapter.py');a=importlib.util.module_from_spec(spec);spec.loader.exec_module(a)
        contract=dict(project=project,image_sha256='0'*64,CPU='fixture-only',observables='fixture',exceptions='fixture',bits=32)
        modules=a.engine(contract);c=modules['portable_compaction_v58'];result=c.compact(bytes.fromhex('89c089c9c3'),0,[dict(start=0,end=4,bytes='89c0')],cs)
        p=c.allocation_problem(result,project+':fixture',image_sha256='0'*64,CPU='fixture-only',contract='fixture-only');assert modules['closure_allocation'].solve(p,z)['selected']==[]
        try:a.engine(dict(contract,project='foreign'))
        except ValueError:pass
        else:raise AssertionError('Foreign contract accepted')
        rows.append(dict(project=project,directory=str(root),generic_fixture_pass=True,uncertified_space_rejected=True,foreign_contract_rejected=True,files=[dict(path=str(f),sha256=hashlib.sha256(f.read_bytes()).hexdigest()) for f in root.iterdir() if f.is_file()]))
    (OUT/'generic-compaction/transfer.json').write_text(json.dumps(dict(status='PASS_ADDITIVE_METHOD_ONLY',projects=rows,source_offsets_or_certificates_transferred=False),indent=2));print('GENERIC TRANSFER PASS',len(rows),flush=True)
if __name__=='__main__':main()
