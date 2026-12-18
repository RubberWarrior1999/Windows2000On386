"""Publish an additive, validated generic SSA regression pack, never offsets."""
import concurrent.futures,hashlib,json,subprocess,sys
from pathlib import Path
R=Path(__file__).resolve().parent;O=R/'reports/performance-v57/extension'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    previous=json.loads((R/'reports/performance-v57/generic-transfer.json').read_text())
    projects=list(dict.fromkeys([p['project'] for p in previous['projects']]+['server2003-partial-superopt-v26','386-direct-kernel-lab']))
    files=[x['filename'] for x in previous['projects'][0]['files']]+['ssa_division_v57x.py','test_ssa_division_v57x.py']
    def one(project):
        root=R.parent/project;assert root.is_dir();destination=root/'research/ssa-edges-v57x';destination.mkdir(parents=True,exist_ok=False)
        copied=[]
        for name in files:
            source=R/name;target=destination/name;target.write_bytes(source.read_bytes());assert sha(target)==sha(source);copied.append(dict(filename=name,path=str(target),sha256=sha(target)))
        (destination/'README.md').write_text('''# Regresión SSA de estados de aristas

La unión considera el estado **actual de cada arista predecesora**. Un estado
anterior de esa misma arista no constituye otra entrada de ejecución. La prueba
`late-predecessor-recompute` reproduce la pérdida con el algoritmo anterior y
comprueba que la implementación corregida conserva la relación DIV.

Ejecutar `python test_ssa_division_v57x.py validation.json` desde esta carpeta.
Se comprueban también entradas que eluden DIV, raíces interiores, CDQ,
PUSH/POP y la invalidación ante escrituras explícitas y STOSD.

Este paquete es aditivo: no sobrescribe revisiones ni validaciones anteriores.
No traslada offsets, costes, permisos de integración ni excepciones de pruebas
de CPU. Los resultados se limitan al CFG de raíces conocidas; las entradas
indirectas, los eventos de memoria, las excepciones y la estabilidad requieren
certificación local. Conservar DIV/IDIV y sus caminos #DE.
''',encoding='utf-8')
        completed=subprocess.run([sys.executable,str(destination/'test_ssa_division_v57x.py'),str(destination/'validation.json')],cwd=destination,capture_output=True,text=True,creationflags=0x08000000,timeout=120)
        (destination/'validation.log').write_text(completed.stdout+completed.stderr);assert completed.returncode==0,(project,completed.stderr)
        validation=json.loads((destination/'validation.json').read_text());assert validation['status']=='PASS' and len(validation['cases'])==10
        assert all(sha(Path(row['path']))==row['sha256'] for row in copied)
        result=dict(project=project,directory=str(destination),files=copied,status='PASS',tests=len(validation['cases']),validation_sha256=sha(destination/'validation.json'),previous_package_modified=False,
            offsets_costs_or_integration_permissions_imported=False,active_foreign_analyzer_overwritten=False)
        (destination/'manifest.json').write_text(json.dumps(result,indent=2));print('SSA EDGE TRANSFER PASS',project,flush=True);return result
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:rows=list(pool.map(one,projects))
    (O/'SSA-edge-transfer.json').write_text(json.dumps(dict(status='PASS',projects=rows,projects_validated=len(rows),new_regression_distinguishes_legacy_algorithm=True,
        unknown_preconditions_not_approved=True,strict_references_modified=False,ISO_changes=0),indent=2))
if __name__=='__main__':main()
