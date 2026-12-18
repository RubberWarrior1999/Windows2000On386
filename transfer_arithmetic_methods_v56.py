"""Install an isolated research adapter; do not alter another project's patch."""
import hashlib,json
from pathlib import Path
import constant_fold_v56 as f

PROJECTS=['nt4-386-audit','xp386-port','xp486-cpuid','486-optimization-lab','server2003-superopt-v22',
    '386-direct-kernel-lab','win98fe-386-audit','win98se-386-audit','winme-386-audit','vista-486-plan-20261026','windows7-486']
FILES=['arithmetic_knownbits_v56.py','portable_arithmetic_proofs_v56.py','portable_constant_audit_v56.py']

def main():
    rows=[]
    for name in PROJECTS:
        project=f.R.parent/name;assert project.is_dir()
        dest=project/'research/arithmetic-v56';dest.mkdir(parents=True,exist_ok=True);sources=[]
        for filename in FILES:
            data=(f.R/filename).read_bytes();target=dest/filename
            if target.exists():assert target.read_bytes()==data,'Do not overwrite a local research edit'
            else:target.write_bytes(data)
            sources.append(dict(path=str(target),sha256=hashlib.sha256(data).hexdigest()))
        readme='''# Técnicas aritméticas v56 trasladadas desde Windows 2000

Esta carpeta añade una línea de investigación aislada. No modifica el parche,
la referencia estricta, la ISO ni los discos de este proyecto.

Incluye productos completos de8/16/32 bits con resultados de16/32/64, registros
parciales, propagación de constantes/bits conocidos y un punto fijo conservador
del CFG. Las uniones intersectan hechos de todos los predecesores modelados;
las llamadas y operaciones desconocidas no crean constantes. LOOP modifica
su contador y los conteos de desplazamiento solo usan los cinco bits efectivos.

Ejecutar las demostraciones y regresiones permanentes:

```powershell
python research/arithmetic-v56/portable_arithmetic_proofs_v56.py --output research/arithmetic-v56/validation.json
```

Auditar un PE32 propio, sin escribir el binario:

```powershell
python research/arithmetic-v56/portable_constant_audit_v56.py RUTA_DEL_BINARIO --output research/arithmetic-v56/local-audit.json
```

El adaptador entrega candidatos de descubrimiento. No traslada offsets ni
tiempos de CPU de Windows 2000. Cada proyecto debe demostrar de nuevo entradas,
relocaciones, flags vivos, datos, memoria/COW, excepciones, ABI, atomicidad,
perfiles de CPU y estabilidad. Las constantes obtenidas en un CFG conocido no
cierran por sí solas las entradas indirectas desconocidas. El adaptador PE32 no
se presenta como decodificador NE ni x64.

No plegar pruebas de hardware: el producto417A000h*81h es matemáticamente
constante, pero se usa para observar fallos de MUL en la detección de CPU.
Reemplazarlo por un resultado previsto elimina esa observación. La validación
incluye este rechazo y el contraejemplo de entrar con ECX libre.

Las 37 pruebas portables conservan mitades altas no nulas y validan productos,
registros parciales y flags finales del plegado condicionado. Su PASS certifica
la técnica y el adaptador, no un sitio local ni la integración en Windows.
'''
        (dest/'METHODS-ES.md').write_text(readme,encoding='utf-8')
        record=dict(project=name,directory=str(dest),sources=sources,origin=str(f.O),
            authority='Explicit user request to transfer demonstrated double-width multiplication and constant-propagation techniques to the other projects',
            binary_offsets_copied=False,CPU_timings_inherited=False,active_media_changed=False,existing_patch_files_changed=False,
            strict_reference_changed=False,production_promoted=False)
        (dest/'provenance.json').write_text(json.dumps(record,ensure_ascii=False,indent=2)+'\n',encoding='utf-8');rows.append(record)
        print('TRANSFERRED METHODS',name,flush=True)
    f.s.v.dump(f.O/'cross-project-transfer.json',dict(status='INSTALLED_PENDING_LOCAL_METHOD_CHECKS',projects=rows,
        source_models_are_project_neutral=True,production_promoted=False))

if __name__=='__main__':main()
