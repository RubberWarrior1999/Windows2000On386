"""Reproducible local report and integrity checks; never edits input binaries."""
import collections,csv,json,sys,unittest,hashlib
from pathlib import Path
from active_helpers_v58 import R,O,read,sha
from helper_closure_v59 import OUT,put
def file_sha(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for block in iter(lambda:f.read(4<<20),b''):h.update(block)
    return h.hexdigest()
def main():
    inv=read(OUT/'inventory.json');summary=inv['summary'];rank=read(OUT/'ranked-alternatives.json');integer=read(OUT/'integer-results.json');dib=read(OUT/'DIBENG-read-copy-validation.json');rows=rank['ranked_site_CPU_alternatives'];guard_reads=read(OUT/'external-code-read-contracts.json');producer_reads=read(OUT/'producer-read-inventory.json')
    refs=collections.Counter(r['type'] for h in inv['helpers'] for r in h['references']);shared=sorted([h for h in inv['helpers'] if h['shared_by_active_sites']],key=lambda h:(-len(h['sites']),h['id']))
    helpers=[]
    functions=collections.defaultdict(collections.Counter)
    for s in inv['sites']:
        f=s['source_function'] or {};key=(s['image_sha256'],s['module'],f.get('function_root'),f.get('function_name'))
        functions[key][str(s['instruction'])]+=1
    put('by-function.json',[dict(image_sha256=k[0],module=k[1],function_root=k[2],export_name=k[3],instructions=dict(v),boundary_status='inferred_CFG' if k[2] is not None else 'unknown') for k,v in functions.items()])
    for h in inv['helpers']:
        helpers.append(dict(helper=h['id'],module=h['module'],image_sha256=h['image_sha256'],RVA=h['start'],RVA_hex=hex(h['start']),bytes=h['bytes'],purpose=h['purpose'],active_sites=len(h['sites']),joint_sites=h['joint_retirement_sites'],contracts=sorted(set(h['contracts'])),references_by_type=h['remaining_reference_classes'],unknown_reference_classes=h['release_certificate']['unclosed_classes'],overlapping_helpers=h['overlapping_helpers'],certified_free=False))
    with (OUT/'helpers.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.DictWriter(f,fieldnames=list(helpers[0]));w.writeheader();w.writerows({k:json.dumps(v) if isinstance(v,(list,dict)) else v for k,v in h.items()} for h in helpers)
    profiles=[]
    for cpu in sorted({r['CPU'] for r in rows}):
        rs=[r for r in rows if r['CPU']==cpu];beneficial=[r for r in rs if r['simultaneous_bytes_cycles']]
        profiles.append(dict(CPU=cpu,measured_site_alternatives=len(rs),positive_bytes_cycles_alternatives=len(beneficial),distinct_sites_with_simultaneous_gain=len({(r['image_sha256'],r['RVA']) for r in beneficial}),best_cycle_lower_bound=max([0]+[r['measured_saving_interval'][0] for r in beneficial]),certified_free_bytes=0))
    put('per-CPU-priority.json',profiles)
    # All current strict media are read-only; no reuse of a historical hash as
    # though it were a fresh post-task check.
    checks=[]
    for row in read(O/'reference-checks.json')['media']:
        actual=file_sha(row['path']);assert actual==row['sha256'];checks.append(dict(path=row['path'],expected_sha256=row['sha256'],actual_sha256=actual,unchanged=True))
    put('reference-checks.json',dict(project='windows2000',media=checks,binaries_written=0,ISO_written=0,identity_validation_JMPs_modified=0))
    inputs=['inventory-activation.json','runtime-inventory.json','synthesis.json','measurements.json','effective-synthesis.json','joint-DIV-discovery.json']
    sources=[R/n for n in ['helper_closure_v59.py','allocate_helpers_v59.py','template_read_audit_v59.py','report_closure_v59.py','import_guard_reads_v59.py','producer_reads_v59.py','refine_copy_cache_v59.py']]+list((R.parent/'superopt-shared-ssa-v58').glob('*closure*.py'))+[R.parent/'superopt-shared-ssa-v58/helper_dependencies.py',R.parent/'superopt-shared-ssa-v58/test_helper_dependencies.py']
    put('provenance.json',dict(project='windows2000',inputs=[dict(path=str(O/n),sha256=file_sha(O/n)) for n in inputs],sources=[dict(path=str(p),sha256=file_sha(p)) for p in sources],foreign_certificates_imported=False))
    put('summary.json',dict(summary,measured_pairs=104,measured_pair_CPU_cases=520,ranked_site_CPU_alternatives=len(rows),positive_bytes_cycles_alternatives=rank['positive_bytes_cycles'],integer_domains=len(integer['results']),integer_selected=0,DIBENG_separate_project_recipes=sum(x['template_count'] for x in dib['systems']),typed_references=dict(refs),raw_image_reads_unavailable=[x['module'] for x in inv['images'] if x['raw_verification']!='fresh_raw_SHA256_verified']))
    profile_text='\n'.join('| '+p['CPU']+' | '+str(p['positive_bytes_cycles_alternatives'])+' | '+str(p['distinct_sites_with_simultaneous_gain'])+' |' for p in profiles)
    shared_text='\n'.join('| '+h['module']+' | `'+hex(h['start'])+'` | '+str(len(h['sites']))+' | '+str(h['bytes'])+' |' for h in shared[:10])
    text=f'''# Cierre de auxiliares y reutilización de espacio — Windows 2000 v59

## Inventario de transferencias

Las 4.394 transferencias observadas en el perfil Am386 apuntan a **{summary['unique_helpers']} entradas únicas**: {summary['atomic_helpers']} atómicas, 336 BSWAP y 27 de otra compatibilidad. Las 4.031 transferencias atómicas se desglosan por instrucción como `{summary['atomic_by_instruction']}`. Hay **{summary['shared_helpers']} auxiliares compartidos**. La identidad de un auxiliar es imagen SHA-256 + RVA; cuerpos parecidos en otras imágenes no son la misma región.

`transfers.csv` y `inventory.json` enlazan módulo, imagen, instrucción/ventana original, offset de archivo, RVA, tamaño del desvío, cuerpo auxiliar, función inferida y contrato. `helpers.csv` enumera cada conjunto completo de sitios que debe retirarse conjuntamente. Los nombres exportados y raíces CFG son evidencia de pertenencia inferida, no símbolos PDB ni cierre de todas las entradas. Se encontró pertenencia de función para {summary['function_membership_known']} de las 4.394 transferencias; el resto figura como desconocido.

| Módulo | RVA del auxiliar | Sitios dependientes | Bytes del cuerpo |
|---|---:|---:|---:|
{shared_text}

La suma de cuerpos declarados es {summary['helper_body_bytes']} bytes; no representa espacio libre ni reducción de archivo/RAM. Las intersecciones de regiones se conservan como obligaciones de propietarios conjuntos. Las 16 comprobaciones de identidad de controladores permanecen separadas y no se consideran auxiliares atómicos ni espacio recuperable.

## Referencias y contratos de liberación

Se contrastaron los bytes cargados y efectivos con las capturas v58 verificadas por SHA-256. Son ejecuciones de componentes con familia de CPU y un procesador explícitos, no capturas de Windows arrancado. La aprobación del selector no equivale a certificar concurrencia, fallos o integración de cada auxiliar.

El análisis recursivo, limitado a 120.000 instrucciones por imagen/estado, distingue saltos directos, materialización de direcciones, operandos de memoria, punteros reubicados y posibles fuentes de copia. Conserva los accesos internos por separado. Las entradas indirectas, segmentos/DF de copias, referencias externas, comprobaciones de bytes, metadatos de selectores y contextos de excepción sin resolver impiden emitir un certificado de espacio libre. La ausencia de una referencia encontrada no se trata como prueba de ausencia.

Si una imagen en disco no puede releerse, `inventory.json` registra el error y analiza los metadatos de su captura v58 con SHA-256 verificado. La reconstrucción del contenedor PE se hace únicamente en RAM para interpretar directorios; no se presenta como el archivo original recién verificado.

Retirar un sitio significa sustituirlo mediante una implementación 386 compatible y certificada. No significa volver a ejecutar XADD/CMPXCHG/BSWAP nativos en el 386. El cierre también exige impedir que un selector o una ruta de restauración vuelva a instalar el desvío.

## Cruce con mediciones y SSA

Se enlazaron los 104 pares medidos, 520 combinaciones par/CPU, con sus 36 ventanas e imágenes locales. Se priorizan únicamente ahorros simultáneos de bytes y ciclos cuyo límite inferior medido sea positivo. La frecuencia por RVA sigue sin medirse: no se inventa ahorro acumulado ni se suman alternativas incompatibles de una misma ventana.

| Perfil | Alternativas con bytes y ciclos positivos | Ventanas distintas |
|---|---:|---:|
{profile_text}

`ranked-alternatives.json` conserva los intervalos PIT, distancia al desvío activo más cercano y coincidencia de función inferida. Hay {rank['within_1024_of_active_site']} alternativas medidas a menos de 1.024 bytes de un sitio activo. La proximidad por sí sola no certifica espacio contiguo ni alcance de una reintegración. Las 87 coincidencias cercanas de la búsqueda anterior no demostraron todas sus fronteras de instrucción; no se incorporan como productores. Las relaciones SSA DIV/IDIV permanecen como descubrimientos con obligaciones de ventana completa, no como bytes recuperados.

## Modelo entero binario

El modelo compartido incorpora productores, consumidores y cierres. Cada cierre exige retirar todos los sitios dependientes y todas las demás referencias. Cada colocación consume un intervalo físico concreto, con ajuste y alcance certificados; no se mezclan huecos disjuntos por sumar sus tamaños. Las alternativas de un sitio son excluyentes. El orden de dependencias impide ciclos que pretendan financiarse con su propio espacio futuro. Las regiones solapadas no pueden gastarse dos veces.

Las variables están aisladas por proyecto/imagen/CPU/contrato. El dominio del certificado debe coincidir. UNKNOWN no autoriza selección. Se guardan problemas y fórmulas SMT reproducibles. En los {len(integer['results'])} dominios locales, la selección de integración es **0**, porque aún faltan certificados de entradas, lectura/copia, excepciones y colocación. Espacio certificado, reutilización efectiva y reducción de archivo/RAM: **0 bytes**.

## DIBENG y separación de proyectos

Se volvieron a leer tres imágenes locales DIBENG de Windows 98 FE, 98 SE y Me: 42 recetas por imagen, **126 lecturas de descriptores/copias exactas**. La regresión de Unicorn reproduce el acceso inválido cuando bytes del desplazamiento de un salto se copian como instrucciones. No es una nueva observación del generador ejecutándose dentro de Windows.

Se comparte la regla de proteger fuentes de copia, tablas y lecturas de código. No se trasladan sus offsets a Windows 2000. `server2003-helper-closure-v29/adapter.py` admite solamente entradas y certificados locales de Server 2003: sus resultados no se mezclan con este inventario ni con estas mediciones.

## Reproducción y conservación

Desde Downloads, ejecutar con Python 3.14:

```text
python win2000-386-plan/helper_closure_v59.py
python win2000-386-plan/template_read_audit_v59.py
python win2000-386-plan/allocate_helpers_v59.py
python win2000-386-plan/report_closure_v59.py
python -m unittest discover -s superopt-shared-ssa-v58 -p "test_*closure*.py" -v
```

El primer paso reanuda el análisis de referencias ya publicado por contenido. Requiere las imágenes/capturas y resultados v58 vinculados en `provenance.json`. No regenera ISO ni inicia Windows. Las mediciones anteriores conservan sus ROM y resultados originales; no se vuelven a medir para este cruce.

La ISO v43 y el disco estricto coinciden con sus SHA-256 de referencia al finalizar. No se modificaron binarios, selectores, referencias estrictas ni ISO. La guía histórica de regeneración permanece en `documentation/maintenance-20261203`.
'''
    text += f'''\n## Lecturas de implementaciones y ventanas productoras\n\nSe registraron {len(guard_reads['records'])} contratos únicos auxiliar/guardia de lectura de implementaciones importadas. Las comprobaciones de puntero y bytes forman parte de su finalidad. `external-code-read-contracts.json` contrasta proveedores locales identificados mediante la IAT; las capturas independientes no acreditan su orden simultáneo de carga dentro de Windows.\n\n`producer-read-inventory.json` audita las {producer_reads['windows']} ventanas medidas originales, con presupuesto independiente de 60.000 instrucciones por estado. Distingue capturas v58 de mapas virtuales de disco. `window-state-bindings.json` conserva las comprobaciones por imagen y CPU, sin suponer que los auxiliares 386 están activos en 486.\n\nPara reproducir esas dos comprobaciones adicionales, ejecutar `python win2000-386-plan/producer_reads_v59.py` y `python win2000-386-plan/import_guard_reads_v59.py` antes del informe.\n'''
    (OUT/'INFORME.md').write_text(text,encoding='utf-8');print('REPORT v59 complete; strict media hashes unchanged',flush=True)
if __name__=='__main__':main()
