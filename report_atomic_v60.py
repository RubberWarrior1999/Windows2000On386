"""Publish research evidence and its limits; no promotion or OS image writes."""
import collections,csv,json,sys
from pathlib import Path
from active_helpers_v58 import R,read,sha,dependency
from atomic_graph_v60 import OUT,put
from helper_closure_v59 import OUT as PREVIOUS

def main():
    summary=read(OUT/'summary.json');validation=read(OUT/'validation.json');assert validation['passed']
    graph=read(OUT/'dependency-graph.json');guards=read(OUT/'signature-contracts.json');actual=read(OUT/'actual-signature-matchers.json');xadd=read(OUT/'XADD-compatible-proposals.json');reloc=read(OUT/'native-relocation-audit.json');cross=read(OUT/'local-space-cross-reference.json');routes=read(OUT/'CPU-routes.json');allocation=read(OUT/'integer-results.json');inv=read(PREVIOUS/'inventory.json')
    helpers={h['id']:h for h in inv['helpers']};atomic=[r for r in xadd['rows'] if r['purpose']=='atomic_compatibility'];counts=collections.Counter(r['status'] for r in atomic)
    grouped=collections.defaultdict(list)
    for g in guards['signatures']:grouped[g['symbol']].append(g)
    sigtable='\n'.join('| '+name+' | '+str(len(rows))+' | '+str(rows[0]['variants'][0]['length'])+' |' for name,rows in sorted(grouped.items()))
    demands='\n'.join('| '+d['module']+' | `'+hex(d['RVA'])+'` | '+str(d['old_bytes'])+' → '+str(d['inline_bytes'])+' | '+str(d['helper_body_bytes'])+' | '+('Sí; se vuelve a demostrar el extremo' if d['already_historical_native_add_contract'] else 'No se hereda un certificado')+' |' for d in cross['inline_demands'])
    cpus='\n'.join('| '+p['CPU']+' | '+str(sum(s['active_transfer'] is True for s in p['sites']))+' | '+str(sum(s['native_bytes_already_present'] for s in p['sites']))+' |' for p in routes['profiles'])
    labtext='\n'.join('- **'+r['module']+'**: '+str(r['windows'])+' ventanas, '+str(r['removed_then_restored_HIGHLOW'])+' HIGHLOW retiradas y restauradas; '+str(len(r['deltas']))+' bases probadas.' for r in reloc['laboratory_roundtrips'])
    positive=sum(r['simultaneous_gain'] for r in cross['alternatives']);edges=collections.Counter(e['kind'] for e in graph['edges'])
    update=dict(summary,validation=validation,atomic_XADD_results=dict(counts),all_XADD_results=xadd['counts'],known_inline_demands=len(cross['inline_demands']),new_atomic_inline_candidates=sum(not d['already_historical_native_add_contract'] for d in cross['inline_demands']),signatures_verified=len(actual['rows']),certified_free_bytes=0,actual_file_or_RAM_reduction=0,new_PIT_measurements=0)
    put('final-summary.json',update)
    csvrows=[]
    for r in xadd['rows']:
        csvrows.append(dict(module=r['module'],image_sha256=r['image_sha256'],site_RVA=hex(r['RVA']),instruction_RVA=hex(r['instruction_RVA']) if r.get('instruction_RVA') is not None else '',purpose=r['purpose'],helper=r['helper'],status=r['status'],original=r.get('original_instruction',''),proposal=r.get('proposal',''),new_integration_certificate=False))
    with (OUT/'XADD-sites.csv').open('w',newline='',encoding='utf-8') as f:
        writer=csv.DictWriter(f,fieldnames=list(csvrows[0]));writer.writeheader();writer.writerows(csvrows)
    text=f'''# Windows 2000: dependencias de auxiliares atómicos v60

## Resultado y alcance

Se amplió el inventario local de **3.216 entradas atómicas únicas**, **2.594 transferencias XADD atómicas** y **1.196 sitios Interlocked**. El grafo contiene **{summary['nodes']} nodos y {summary['edges']} aristas**. Une control, lecturas de código, firmas, referencias compartidas y propiedad de intervalos. Los resultados de Server 2003 permanecen separados.

**No se autorizó ninguna integración. Espacio certificado libre, bytes reutilizados y reducción real de archivo/RAM: 0.** Las observaciones de activación proceden de componentes v58 controlados; no son capturas nuevas de Windows arrancado. Las pruebas SMT nuevas se etiquetan por su alcance. Los manifiestos históricos no se convierten en certificados nuevos.

## Unión física y retirada conjunta

| Inventario | Suma repetida por transferencia | Unión por imagen | Sobreconteo evitado |
|---|---:|---:|---:|
| Auxiliares atómicos | {summary['naive_per_transfer_bytes']['atomic']} | {summary['physical_bytes']['atomic']} | {summary['naive_per_transfer_bytes']['atomic']-summary['physical_bytes']['atomic']} |
| Todos los auxiliares | {summary['naive_per_transfer_bytes']['all']} | {summary['physical_bytes']['all']} | {summary['naive_per_transfer_bytes']['all']-summary['physical_bytes']['all']} |

Las regiones se unen dentro de una misma imagen identificada por SHA-256. Cuerpos idénticos en imágenes diferentes ocupan espacio independiente. Las 178 entradas compartidas del inventario anterior conservan todos sus sitios dependientes; la mayor reúne 55 sitios en DXTMSFT. Una entrada compartida no equivale a varios cuerpos físicos.

Los componentes fuertemente conexos agrupan dependencias mutuas y propietarios solapados. En las aristas confirmadas de este corpus **no se encontraron grupos con más de un auxiliar**. Esto no acredita ausencia de dependencias indirectas desconocidas. Los proveedores posibles entre imágenes se conservan como obstáculos de cierre; no se convierten en ciclos simultáneos demostrados.

Cada grupo enumera sitios que deben retirarse conjuntamente, referencias entrantes y su unión física. El modelo entero v60 incorpora esas aristas en **{len(allocation['results'])} dominios imagen/CPU**. Los rangos de dependencia exigen que un recurso exista antes de consumirlo; un ciclo de productores no puede financiar su propia retirada. Referencias sin acción certificada bloquean el cierre. Se protegen por separado los **16 JMP de identidad de controladores y sus 16 cuerpos auxiliares**.

## Firmas Interlocked y lecturas de implementación

| Función importada | Contratos auxiliar/firma | Longitud de firma |
|---|---:|---:|
{sigtable}

Las 381 comprobaciones reales CMP/Jcc se leyeron de imágenes locales con SHA verificado. Z3 demostró que su aceptación coincide exactamente con el puntero esperado y una de las dos firmas declaradas. Se conservan el orden y anchura de las lecturas y las direcciones de los caminos de éxito y de retorno a la IAT. Las lecturas exitosas y el preámbulo get-PC existente son precondiciones; esta prueba no certifica fallos de lectura, cambios concurrentes del código, ABI del camino alternativo ni integración.

Las firmas reconocen acceso al argumento de pila, operación XADD, ajuste del resultado cuando corresponde y limpieza de pila RET 4/8. Admiten **LOCK F0 o NOP 90** en una posición concreta. El reconocimiento verifica una implementación conocida, no sólo su nombre importado ni una propiedad semántica universal. Un puntero o cuerpo distinto se dirige al camino alternativo existente. Los dos KERNEL32 locales son proveedores posibles, no una identidad simultánea de carga demostrada. La variante NOP no acredita por sí sola seguridad multiprocesador.

Para optimizar una implementación observada hay que mantener sus bytes reconocidos, o diseñar y demostrar una nueva lista de firmas ligada a versiones, actualizar todos sus consumidores y conservar el camino alternativo, las lecturas/fallos, la ABI y los contratos funcionales. No se elimina ninguna guardia por inferir que es redundante.

El análisis de flags incluye 15 consultas: Increment admite los flags de ADD; Decrement requiere conservar CF y AF. ADD −1, SUB 1 y DEC directos producen contraejemplos. **SUB 1 seguido de CMC** reproduce los flags del patrón XADD −1 / DEC, como ya hace el auxiliar inspeccionado. Esto no elimina las obligaciones de valor devuelto, atomicidad, excepciones y vivacidad del llamador.

## XADD compatible con 386

De las 2.594 transferencias atómicas: **{counts['CONDITIONAL_ENDPOINT_UNSAT']}** tienen equivalencia condicional del extremo demostrada, **{counts['SOURCE_REDEFINITION_NOT_PROVED_BEFORE_OBSERVATION']}** no demuestran una redefinición completa antes de observar el registro y **{counts['HISTORICAL_SNAPSHOT_ONLY_NO_NEW_SITE_PROOF']}** carecen de imagen cruda verificable. Se revisaron además 27 transferencias XADD clasificadas como otras compatibilidades; dos corresponden a contratos históricos native_add de NTOSKRNL.

| Módulo | RVA de sitio | Bytes de ventana | Cuerpo auxiliar asociado | Evidencia previa |
|---|---|---:|---:|---|
{demands}

Las propuestas preservan operandos, dirección, anchura y prefijo LOCK de la operación; sustituyen XADD por ADD y conservan el sufijo que redefine el registro. Z3 comprueba los ocho GPR completos y flags aritméticos finales; los demás flags no cambian. El modelo presupone la misma operación RMW exitosa. **No demuestra todavía permisos, COW, fallos, atomicidad física, orden de memoria, entradas alternativas ni rentabilidad PIT de estas ventanas.** Cambian las fronteras internas de instrucción bajo la línea experimental. Las dos candidatas atómicas nuevas caben en sus ventanas; sus 264 y 275 bytes de auxiliares siguen ocupados hasta cerrar todas las referencias.

## Cruce con aritmética medida y perfiles

Se reutilizan con procedencia explícita **104 pares y 520 mediciones CPU/par de v58**, correspondientes a 1.060 alternativas sitio/CPU. Hay **{positive}** alternativas con ahorro positivo de bytes y del límite inferior de ciclos medidos; no son 308 sitios independientes ni ahorros acumulables. El cruce registra los auxiliares locales más cercanos, sus grupos de retirada y demandas de espacio. **{cross['positive_measured_alternatives_with_local_active_helpers']}** alternativas positivas tienen auxiliares activos en esa misma imagen y perfil. La proximidad no certifica colocación ni alcance de saltos. No hay frecuencia por RVA medida para convertirlos en rendimiento global de Windows.

| Perfil | Transferencias atómicas activas observadas | Sitios ya nativos |
|---|---:|---:|
{cpus}

Para 386 se investigan sustituciones compatibles. En los perfiles 486/Am5x86 el estado de componente v58 ya conserva los 4.031 sitios nativos; no se atribuye un ahorro nuevo a una restauración que no hace falta. No se heredan costes ni certificados entre perfiles. No se añadieron medidas PIT nuevas en v60.

## Reubicaciones: metodología de XP486, evidencia de Windows 2000

Se transfirió únicamente el inventario/planificador genérico PE32 i386, congelado y vinculado por SHA. No se trasladaron offsets, mediciones ni certificados XP. Hay inventarios locales válidos de **255 imágenes atómicas**; a1base.sys queda excluido de pruebas nuevas de imagen y reubicación.

Se hicieron copias sintéticas exclusivamente en RAM: instalar desvíos de laboratorio, neutralizar HIGHLOW de sus ventanas y restaurar bytes y reubicaciones originales. Se contrastó un cargador independiente con pefile, con bases positivas y negativas válidas:

{labtext}

En NTOSKRNL se excluyó explícitamente el delta −0x2000000 porque produciría una base fuera del dominio de 32 bits. Las 550 ventanas y 107 HIGHLOW agregadas de estos ensayos no son nuevas restauraciones instaladas. Se conservaron tamaño y campos; se rechazaron reubicaciones parciales, duplicadas, solapadas, tipos no admitidos y adiciones sin evidencia nativa. Una ranura ABSOLUTE sólo sirve para la misma página salvo reconstrucción del directorio dentro de su presupuesto certificado.

Los selectores reales actúan **después** del cargador. No se puede guardar un E8/E9 efectivo en disco dejando sin revisión las HIGHLOW de la antigua instrucción FF15 u otro operando: el cargador podría modificar ahora el desplazamiento del salto. La introspección de .reloc y el resto de contratos siguen pendientes para cualquier integración.

## Limitaciones y validación

**a1base.sys conserva explícitamente su limitación:** sólo se usa la evidencia histórica de captura v58; no hay nueva lectura verificable del archivo ni nuevo certificado de imagen, reubicación o integración. pca200e.sys mantiene también su limitación de lectura en el inventario general. La coincidencia histórica no se presenta como evidencia fresca.

Pasaron **{validation['tests']} regresiones**, incluidas regiones duplicadas/solapadas, ciclos, propiedad por imagen, falta de certificados, dependencias circulares de capacidad, redefinición parcial, observaciones de memoria y límites de reubicaciones. Se conservan **{validation['active_query_records']} consultas SMT activas: {validation['UNSAT']} UNSAT y {validation['SAT_counterexamples']} contraejemplos SAT**, sin UNKNOWN aceptados como pruebas. Son pruebas con distintos alcances, no certificados completos de sustitución. Los hashes de consultas y fórmulas se verifican sobre serialización LF reproducible.

La ISO v43 y el disco de referencia conservan sus SHA-256 tras una nueva lectura completa. No se modificaron binarios, selectores, ISO ni los 16 controles de identidad. No se ejecutaron instalación, arranque, escritorio ni pruebas nuevas de estrés/concurrencia. No se promociona esta línea experimental.

## Reproducción

Desde Downloads, con el Python 3.14 y dependencias locales existentes:

```text
python win2000-386-plan/atomic_graph_v60.py
python win2000-386-plan/atomic_contracts_v60.py
python win2000-386-plan/signature_matchers_v60.py
python win2000-386-plan/native_restoration_v60.py
python win2000-386-plan/allocate_atomic_v60.py
python win2000-386-plan/validate_atomic_v60.py
python win2000-386-plan/report_atomic_v60.py
```

Los comandos producen sólo informes, fórmulas y copias en RAM. No regeneran ni parchean ISO. Requieren los insumos locales v58/v59 y las imágenes identificadas en la procedencia. `XADD-sites.csv` contiene todos los offsets; `dependency-graph.json`, `interval-unions.json`, `actual-signature-matchers.json`, `local-space-cross-reference.json` e `integer-problems.json` conservan el detalle auditable. Las instrucciones históricas de regeneración de medios siguen en `documentation/maintenance-20261203`.
'''
    (OUT/'INFORME.md').write_text(text,encoding='utf-8',newline='\n')
    files=[R/name for name in ['atomic_graph_v60.py','atomic_contracts_v60.py','signature_matchers_v60.py','native_restoration_v60.py','allocate_atomic_v60.py','validate_atomic_v60.py','report_atomic_v60.py','test_atomic_v60.py']]
    files += [R.parent/'superopt-shared-ssa-v58'/name for name in ['closure_allocation.py','temporary_ssa.py']]
    files += [R/name for name in ['active_helpers_v58.py','helper_closure_v59.py','portable_register_model_v57.py','portable_arithmetic_proofs_v56.py']]
    versions=dict(python=sys.version,z3=dependency('z3').get_version_string(),capstone=dependency('capstone').__version__,pefile=dependency('pefile').__version__)
    put('source-provenance.json',dict(sources=[dict(path=str(p),sha256=sha(p.read_bytes())) for p in files],versions=versions,upstream_inputs=read(OUT/'evidence-provenance.json'),relocation_method=reloc['method'],edge_types=dict(edges),OS_images_modified=False))
    print('REPORT v60 complete; no integration or media changes',flush=True)

if __name__=='__main__':main()
