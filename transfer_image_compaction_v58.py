"""Additive r2 distribution; no binary, offset, cost or certificate is exported."""
import hashlib,importlib.util,json,sys
from pathlib import Path
from transfer_compaction_v58 import PROJECTS
from recover_windows_v57x import R
from investigate_boot_v58 import OUT
ADAPTER='''import hashlib,importlib.util,json,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
def engine(contract):
    manifest=json.loads((HERE/'manifest.json').read_text())
    if contract.get('project')!=manifest['project']:raise ValueError('Foreign project')
    if contract.get('bits')!=32 or not contract.get('CPU') or not contract.get('observables') or not contract.get('exceptions'):raise ValueError('Local PE32 contract required')
    digest=contract.get('image_sha256','')
    if len(digest)!=64 or any(c not in '0123456789abcdef' for c in digest):raise ValueError('Local SHA256 required')
    for name,h in manifest['sources'].items():
        if hashlib.sha256((HERE/name).read_bytes()).hexdigest()!=h:raise ValueError('Source changed')
    modules={}
    for name in ['portable_compaction_v58','portable_image_compaction_v58','closure_allocation','helper_dependencies']:
        spec=importlib.util.spec_from_file_location(name,HERE/(name+'.py'));m=importlib.util.module_from_spec(spec);sys.modules[name]=m;spec.loader.exec_module(m);modules[name]=m
    return modules
'''
def main():
    paths=[R/'portable_compaction_v58.py',R/'portable_image_compaction_v58.py']+[OUT/'generic-compaction/shared-source'/n for n in ['closure_allocation.py','helper_dependencies.py']]
    sources={p.name:p.read_bytes() for p in paths};hashes={n:hashlib.sha256(b).hexdigest() for n,b in sources.items()};rows=[]
    for project in PROJECTS:
        root=R.parent/project/'portable-compaction-v58-r2';root.mkdir(exist_ok=False)
        for n,b in sources.items():(root/n).write_bytes(b)
        (root/'adapter.py').write_text(ADAPTER)
        (root/'manifest.json').write_text(json.dumps(dict(project=project,sources=hashes,offsets_transferred=False,costs_transferred=False,certificates_transferred=False,production_integrated=False),indent=2))
        (root/'README.txt').write_text('Adaptador PE32 i386 experimental. Exige SHA256 exacto de la imagen, CPU y contrato locales. Recalcula referencias declaradas, exportaciones, entrypoint y HIGHLOW. Las entradas indirectas, observadores, excepciones, ubicación/capacidad de reubicaciones y medidas siguen siendo obligaciones independientes. Devuelve propuestas sin escribir binarios. Ningún byte potencial se considera certificado ni reutilizado. No incluye offsets, costes, certificados ni autorizaciones de integración de otro proyecto. NE/LE necesitan adaptadores propios.\n',encoding='utf-8')
        spec=importlib.util.spec_from_file_location('local_adapter',root/'adapter.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
        c=dict(project=project,image_sha256='0'*64,CPU='fixture',observables='fixture',exceptions='fixture',bits=32)
        modules=m.engine(c)
        try:modules['portable_image_compaction_v58'].propose(b'foreign','0'*64,0,1,[],None,None,project=project,CPU='fixture',contract='fixture')
        except ValueError as e:assert 'SHA256' in str(e)
        else:raise AssertionError('Foreign bytes accepted')
        for bad in [dict(c,project='foreign'),dict(c,bits=16),dict(c,image_sha256='z'*64)]:
            try:m.engine(bad)
            except ValueError:pass
            else:raise AssertionError('Invalid contract accepted')
        rows.append(dict(project=project,path=str(root),checks_passed=4,files={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in root.iterdir() if p.is_file()}))
    (OUT/'generic-compaction/transfer-r2.json').write_text(json.dumps(dict(status='PASS_METHOD_ONLY_ADDITIVE',projects=rows,offsets_transferred=False,certificates_transferred=False),indent=2));print('R2 TRANSFER PASS',len(rows),flush=True)
if __name__=='__main__':main()
