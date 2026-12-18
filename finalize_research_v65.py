"""Compact evidence manifest, persistent task state and Spanish v65 report."""
import hashlib,shutil,json,statistics,gzip,time
from dxt_v65 import *
from storage_v65 import monitor
def main():
    storage=monitor();profile=read(O/'profile-comparison.json');generation=read(O/'generation-pairs.json');server=read(O/'timing/results.json');math=read(O/'timing/math-results.json');matrix=read(O/'acceptance/matrix.json');joint=read(O/'Windows/joint-analysis.json');modular=read(O/'math/modular-synthesis.json');bits=read(O/'math/bit-demand.json');audit=read(O/'audit/stack-copies.json');cfg=read(O/'reachability/summary.json')
    update('Windows-workloads','partial',dict(joint='Windows/joint-analysis.json',partial_sites=10,new_partial_sites=7,recognized_partial=80,complete_workloads=0,attempts=['r1 Windows reached; workload partial','r2 stopped before kernel','r3 stopped before kernel'],critical_file_comparison='Windows/persistence-compare.json'),['No completed and source-qualified joint workload','Reboot/cold-start issue before kernel; cause not established','Setup/Execute, surfaces, IE filters and directed fallback not executed','No 142/128 real-Windows acceptance or clean shutdown/stability validation'])
    save('Windows/manual-stops.json',dict(stops=[dict(label='v65-dxt-joint-COM-r2',PID=17208,reason='No kernel, repeated BIOS/loader checkpoints; executable and VM command line checked before stop'),dict(label='v65-dxt-joint-COM-r3',PID=10640,reason='No kernel after controlled config/NVR retry; stopped to free shared resources')],other_projects_stopped=False,exceptions_after_stop='Private emulator exited before capture is the expected harness consequence of these deliberate stops, not an independent Windows crash'))
    q=read(O/'queue.json')
    extra=[('bit-mathematics','done','math/bit-demand.json'),('modular-synthesis','done','math/modular-synthesis.json'),('USE16-mathematics-PIT','done','timing/math-results.json'),('contract-composition','partial','graph/composition.json'),('storage-policy','done','storage.json')]
    for task,state,artifact in extra:
        if not any(r['id']==task for r in q['tasks']):q['tasks'].append(dict(id=task,priority=10,dependencies=[],initial_state='pending',state=state,evidence_needed=artifact,tests=[artifact],results=[artifact],closed_contracts=[],blockers=[] if state=='done' else ['Windows applicability remains open'],next_action='Reuse local properties under matching contracts'))
    mapping={'profile-baseline':['baseline/profile.json'],'optimize-and-compare':['profile-comparison.json','optimized/checkpoint.json','generation-pairs.json'],'server-measurements':['timing/results.json','components/results.json'],'server-acceptance':['acceptance/matrix.json'],'DXT-local-contracts':['DXT/differential.json','DXT/local-contracts.json','DXT/pretouch.json'],'extended-audit':['audit/stack-copies.json'],'CFG-resume':['reachability/summary.json'],'Windows-workloads':['Windows/counter-gate.json','Windows/joint-analysis.json','Windows/persistence-compare.json']}
    for task in q['tasks']:
        if task['id'] in mapping:task['tests']=mapping[task['id']]
        if task['id']=='DXT-local-contracts':task['closed_contracts']=['Local full-overwrite kill','Conditional disjoint byte observation','Common-prefix stack pre-touch byte geometry'];task['next_action']='Prove mapping lifetime, async observers and exception recovery in actual consumers'
    save('queue.json',q)
    # Archive small sources by content; large binaries/disks/RAM are referenced
    # in place, never included in another ZIP or copied into documentation.
    names=['dxt_v65','server_timing_v65','server_accept_v65','dxt_local_v65','dxt_windows_v65','gate_windows_joint_v65','audit_stack_v65','graph_contracts_v65','resume_cfg_v65','use16_math_v65','server_component_v65','bit_math_v65','compare_profile_v65','storage_v65','retry_windows_v65','repair_windows_v65','analyze_windows_joint_v65','generation_pairs_v65','dxt_pretouch_v65','modular_synthesis_v65','checkpoint_cache_v65','test_cache_v65','test_cache_v65b','test_modular_v65','finalize_research_v65']
    paths=[R/(n+'.py') for n in names]+[R.parent/'superopt-shared-ssa-v61'/n for n in ['contract_cache_v65.py','contract_cache_v65b.py','lane_search_v65.py','contract_graph_v65.py','bit_demand_v65.py','modular_arithmetic_v65.py']]
    sources=[]
    for path in paths:
        digest=sha(path);dest=O/'sources'/digest/path.name;dest.parent.mkdir(parents=True,exist_ok=True)
        if dest.exists():assert sha(dest)==digest
        else:shutil.copyfile(path,dest)
        sources.append(dict(path=str(path),archive=str(dest),sha256=digest))
    # The checkpoint recorded the wrapper before its later SSD guard was added.
    # Preserve that exact older source as well, rather than changing the record.
    checkpoint=read(O/'optimized/checkpoint.json');oldhash=next(r['sha256'] for r in checkpoint['models'] if r['path']==str(R/'dxt_v65.py'))
    current=(R/'dxt_v65.py').read_text();block="    # Fresh profiled runs publish thousands of records. They are deferred under\n    # the low-storage policy; existing results remain available for math/review.\n    from storage_v65 import monitor\n    space=monitor()\n    if space['free_bytes']<=25*2**30 or space['session_logical_bytes']+(512<<20)>5_000_000_000:raise RuntimeError('Storage policy defers a fresh corpus publication')\n"
    old=current.replace(block,'').encode();assert hashlib.sha256(old).hexdigest()==oldhash
    dest=O/'sources'/oldhash/'dxt_v65.py';dest.parent.mkdir(exist_ok=True)
    if not dest.exists():dest.write_bytes(old)
    save('sources.json',dict(files=sources,benchmark_wrapper_sha256=oldhash,benchmark_wrapper_archive=str(dest),large_artifacts_not_duplicated=True))
    timings=[]
    for selected in read(O/'timing/selection.json')['rows']:
        family=selected['family'];values=[next(r for r in server['rows'] if r['family']==family and r['CPU']==cpu and r['unroll']==2 and r['tag']=='r1' and not r['control']) for cpu in ['am386-dx40','intel-dx2-66','intel-dx4-100','amd-am5x86-133','amd-am5x86-160']]
        timings.append('| '+family+' | '+str(values[0]['old_bytes'])+' → '+str(values[0]['new_bytes'])+' | '+' | '.join(f'{r["mean_cycles_saved"]:+.3f}' for r in values)+' |')
    samples=read(O/'compressed-ram.json')['records'];saved=sum(r['original_bytes']-r['compressed_bytes'] for r in samples);upper_peak=storage['peak_session_logical_bytes']+saved
    comparison=[('Pruebas Server de estados finales',1313,'Se conservan; no nuevos certificados de integración'),('Grupos Server ejecutados diferencialmente','No añadido en v64','89 grupos / 2.848 comparaciones'),('Grupos Server medidos específicamente',0,'12 grupos / cinco CPU / 7.680 muestras'),('Aritmética USE16/USE32','Permutaciones medidas','Seis familias nuevas / 3.840 muestras'),('DXT Windows consumidores históricos',7,'10 en observaciones parciales; siete fuera del conjunto anterior'),('Llamadas DXT reconocidas',224,'80 parciales en otra carga; no sumar como frecuencia de sistema'),('Fallback observado en carga COM',0,'0 parcial; no demuestra código muerto'),('Bytes Server potenciales',3282,'3.282 conservados / cero certificados'),('DXT potencial','9 o 23','9 o 23; no se suman'),('Bytes certificados/asignados/reutilizados',0,'0 / 0 / 0'),('Trampolines retirados',0,0),('Variantes Windows integradas',0,0)]
    table='\n'.join('| '+str(a)+' | '+str(b)+' | '+str(c)+' |' for a,b,c in comparison)
    report=f'''# Server 2003, DXTMSFT y superoptimizador compartido — v65

6 de diciembre de 2026. Sesión de implementación, pruebas y mediciones con cola persistente. **Sin integración ni promoción de ISO.** RAW v62 e ISO v43 conservan sus SHA-256 esperados; véase `preservation/protected.json`. La línea Strict y las semillas históricas permanecen como referencia.

## Comparación v64 → v65

| Resultado | v64 | v65 |
|---|---|---|
{table}

Los resultados repetidos para perfilar o comprobar caché se identifican como reproducciones, no como optimizaciones nuevas. Las observaciones COM son parciales y todavía no constituyen un perfil cualificado completo.

## Rendimiento del instrumental

Se perfiló realmente el mismo corpus de 124 grupos con igual presupuesto: 1.922.900 transiciones y 4.846 candidatos. Los conjuntos de bytes, métricas de enumeración, presupuestos y claves de las pruebas resultaron idénticos en ambos ejecutables. Los originales y semillas no consumen el presupuesto nuevo.

Referencia con cProfile: **1.658,469 s**. Variante transaccional: **522,841 s**, cociente observado **3,172**. La referencia dedicó 899,405 s acumulados a `publish`; 38.893 llamadas a fsync consumieron 427,336 s propios. Se sustituyeron decenas de miles de publicaciones de archivos temporales por una base SQLite WAL con confirmaciones antes de publicar cada grupo, manteniendo la identidad de las consultas de v64. La variante realizó 353 commits.

Cada ejecución resolvió 19.384 consultas: son reproducciones del corpus, no 19.384 nuevos teoremas arquitectónicos. `solver.check` acumuló 137,758 s en la referencia y 78,414 s en la variante; esa variación también muestra la influencia de la carga externa. El valor histórico v64 de 514,941 s no tuvo instrumentación y carga idénticas, por lo que no se compara directamente como si fuese el mismo experimento.

Se conservan pstats y categorías de tiempo propio de generación, decodificación, Z3, serialización, caché, JSON/hashes y E/S en [profile-comparison.json](research-v65/profile-comparison.json). Los tiempos acumulados anidados no se suman. Queda una categoría residual explícita; no se atribuyen costes residuales arbitrariamente a Z3.

Comparación adicional del generador sin E/S ni solver, entradas cargadas una vez y orden ABBA: referencia 16,691/20,295 s, variante 15,372/14,303 s. Todas las huellas y transiciones coinciden. Son cuatro observaciones bajo carga compartida, no una caracterización estadística exhaustiva. [Datos](research-v65/generation-pairs.json).

La caché preservó 19.384 respuestas verificadas por contenido y contrato. Su comprobación SQLite dio `ok`; 64 consultas de reanudación se reutilizaron con cero SMT nuevos. El checkpoint es compacto y está ligado a fuentes, entradas y presupuestos. No se transfieren certificados entre SO.

La variante posterior `contract_cache_v65b.py` reduce además la sección crítica de escritura: acumula cálculos fuera de la transacción y confirma el lote al publicar. Pasaron las regresiones de ausencia de bloqueo durante cálculo y rollback ante conflicto. Esta revisión B **no** es la variante a la que se atribuyen los 522,841 s; se conserva la versión medida.

## Server 2003: aceptación y experimentos

La matriz individual cubre las 1.313 ventanas de las 1.423 imágenes verificadas en v64. Conserva imagen/compilación/RVA, bytes, registros, temporal, flags, contratos, frecuencia desconocida y estado de integración. La revisión nueva de CFG se concentró en doce candidatos: siete tienen límites vistos desde raíces directas; cinco no aparecieron dentro del presupuesto. No se hallaron entradas directas internas en ese recorrido, pero las indirectas y lectores de código siguen abiertos. Ninguna ventana aislada se presenta como función completa certificada.

Los 89 grupos pasaron **2.848 comparaciones concretas** en Unicorn, separadas de SMT y de PIT. Preservan los ocho GPR y flags en esos casos normales; no certifican el gestor de memoria de Windows.

Se midieron doce grupos reales de NTKRNLMP y WIN32K, elegidos por prioridad de módulo y excluyendo conflictos con EBP, reservado al bucle. Cada grupo se vincula a todos sus sitios de origen en `timing/selection.json`. Veinte arranques privados, cinco CPU, u1/u2, dos repeticiones, A/A y órdenes ABBA/BAAB: **7.680 registros, 480 comparaciones**. Código en el mismo buffer, sin capturas de memoria por iteración, todos los estados finales coincidentes. ROM, CS, CPU observada, hash de manifiesto y denominador PIT comprobados.

Ciclos ahorrados por operación con u2, primera repetición; positivo favorece la candidata. Todos los intervalos, controles y ambas repeticiones se conservan en JSON/CSV.

| Fuente / RVA | Bytes | Am386 40 | DX2 66 | DX4 100 | Am5x86 133 | Am5x86 160* |
|---|---:|---:|---:|---:|---:|---:|
{chr(10).join(timings)}

*160 MHz es experimental. Las 48 comparaciones A/B Am386 favorecieron a la alternativa; las otras 192 favorecieron al original en tiempo. Las alternativas compactas se retienen para restricciones de espacio. Son costes de estas ventanas bajo el montaje ROM de 86Box 5.2, no mejoras de Windows ni de hardware físico. El catálogo conserva perfiles y contratos separados y los originales incluso cuando quedan dominados localmente.

Libro Server: unión de 3.282 bytes potenciales, **cero certificados, asignados o reutilizados**. No se importan los 381 relays ni los 3.429 bytes de Windows 2000. Los obstáculos actuales son entradas indirectas, lectores/copiadores de código, layout/fixups, lectura de instrucciones y validación real del componente. [Matriz](research-v65/acceptance/matrix.json), [costes](research-v65/timing/results.json), [CSV](research-v65/timing/server-comparisons.csv).

## DXTMSFT: avances locales y límites

Se conservan original 151, XCHG 142 y contextual 128. Se ejecutaron **768 comparaciones CPL3** en Unicorn, incluyendo una región de pila de 16 KiB, GPR completos, flags y reparación modelada de permisos. Pasaron todas. La mitad corresponde a 142 y la mitad a 128; los 96 casos de 142 con semillas 0–15 repiten escenarios anteriores con observación ampliada de pila. No se contabilizan como una nueva certificación Windows.

Pruebas nuevas de composición local: una sobrescritura completa mata el residuo anterior y un observador explícitamente separado no lo ve. Se conservan contraejemplos para sobrescritura parcial y alias escapado. No existe una zona roja implícita bajo ESP.

La demostración ligada a los bytes reales del prefijo `PUSHFD; PUSH EAX; CALL next; POP EAX` comprobó que tanto el operando de XCHG como el PUSH ECX antiguo se ubican en ranuras ya escritas por ese prefijo común. Esto cierra geometría de primer acceso bajo entrada legítima; **no** demuestra estabilidad de permisos, residencia, COW, observadores asíncronos ni contexto excepcional posterior. Una composición condicional requiere explícitamente vida útil estable del mapeo; un contraejemplo SAT muestra por qué el contacto previo no basta sin esa premisa. [Prueba](research-v65/DXT/pretouch.json).

Las dos variantes mantienen obligaciones independientes. La huella máxima de guarda de 17 bytes y sus dominios de v64 se reutilizan como premisas locales, sin convertirlos en certificados globales. Nueve bytes o 23, unión 23; cero disponibles.

## Windows real: ejecutado, parcial y fallos del entorno

Se creó **una sola copia privada** de 2.265.661.440 bytes a partir de RAW v62 y se reutilizó. El DLL original del sistema no se sustituyó: se instaló `DXT65.DLL` como componente de laboratorio. Cada uno de los 55 sitios dispone de su propio cuerpo instrumentado y de dos contadores, reconocido/fallback; no existe una etiqueta global de consumidor que pueda confundirse entre hilos. Los 110 casos de prueba de esa instrumentación pasaron antes de arrancar Windows.

La carga enumera clases registradas cuyo proveedor es DXTMSFT, solicita sus fábricas y ejercita CreateInstance, QueryInterface, AddRef y Release. En el primer arranque se observaron Explorer y el proceso de prueba. El registro detenido conserva siete snapshots estrictamente válidos y monotónicos, **80 llamadas reconocidas y diez consumidores**, siete de ellos fuera de los siete históricos. Son observaciones conjuntas de una carga dirigida parcial, sin tasa por segundo ni representatividad. No se suman a las 224 llamadas históricas como si compartieran intervalo.

No se alcanzó `COMPLETE`; una lectura del log incompleto contenía datos no válidos y se conserva como evidencia negativa. El analizador solo admite filas con exactamente 110 palabras hexadecimales y mantiene la falta de cualificación. Los diez consumidores no se presentan como nuevos contratos de aplicación 128/142. El log DrWatson extraído coincidió exactamente con el del maestro: sus excepciones eran históricas y no se atribuyen a este ensayo.

El segundo arranque no cargó el kernel y quedó en servicios BIOS/cargador. Se cerró únicamente el PID propio tras comprobar ejecutable y comando. El tercer intento restauró NVR de la referencia, la ruta absoluta del disco, añadió comprobación de bytes cargados y registro por líneas, reutilizando el mismo RAW privado. Tampoco cargó el kernel y se cerró tras checkpoints de espera. La restauración de ruta/NVR no demostró resolver el problema; su causa permanece abierta.

La comparación detenida de NTLDR, NTDETECT, BOOT.INI y siete componentes centrales dio los mismos hashes que RAW v62; no se observó restauración de esos archivos en este ensayo. No se desactivaron protecciones. Las excepciones del lanzador tras cerrar esos PID se registran como consecuencia de la parada deliberada, no como nuevos crashes de Windows.

**No se ejecutaron** Setup/Execute con superficies, filtros IE, proveedor fallback, A/B Windows de 142/128, apagado limpio o estabilidad prolongada de una variante optimizada. El intento de reinicio privado no fue estable. Permanecen en cola; no se fabrica una integración para superarlos. [Observaciones](research-v65/Windows/joint-analysis.json), [comparación de persistencia](research-v65/Windows/persistence-compare.json), [paradas](research-v65/Windows/manual-stops.json).

## Matemática y USE16

Se añadieron **156 propiedades** de demanda de bits para anchuras 8/16/32, máscaras, extensiones y operaciones constantes. El análisis es conservador con los acarreos y separa flags y memoria. No autoriza por sí solo a descartar registros completos.

El generador afín enmascarado selecciona automáticamente aritmética parcial de 8/16 bits y extensión final según la máscara. Produjo **16 alternativas más sus 16 originales**, con 32 pruebas no vacuas y **256 comparaciones concretas USE32**. Incluye 365, 100, −146097 y coeficientes congruentes, desplazamientos negativos y máscaras con huecos. Se comprueban todos los GPR y flags definidos por CMP final, sin exigir bits superiores de ESI en cero.

El modelo nuevo IMUL distingue flags definidos e indefinidos. Las variables indefinidas de codificaciones distintas se mantienen independientes; la regresión con LAHF demuestra que una bandera indefinida copiada a AH continúa siendo observable aunque después CMP redefina flags. Se conservan la primera revisión y su evidencia antes del endurecimiento. De las 256 comparaciones concretas, 128 son controles con el original y 128 corresponden a las alternativas. Estas familias son sintéticas; no se afirma haberlas encontrado ya en una RVA nueva.

Se ejecutaron además seis familias aritméticas en USE16 y USE32 —máscaras/MOVZX, escala LEA, registros parciales, cancelación afín y extensión— en los cinco perfiles: **3.840 registros y 240 comparaciones**. Los CMP finales hacen explícito el contrato de flags muertos de las operaciones sustituidas. Las variantes de menor tamaño que pierden ciclos se conservan. Son resultados ROM, sin traslado de ganancias a NTVDM o Windows 9x. [Catálogo](research-v65/timing/math-results.json), [síntesis modular](research-v65/math/modular-synthesis.json).

## Auditoría y grafos

Se ejecutaron regresiones sobre seis copias exactas del modelo de vivacidad. La copia histórica v62 reproduce el antecedente contradictorio aceptado; las otras cinco, incluida NT4 v50, lo rechazan. No se modificaron las copias históricas ni se invalidan en bloque todos sus teoremas. El alcance no cubre automáticamente copias renombradas o imports dinámicos. Se mantienen los 696 registros y 44 contextos auditados en v64 sin contarlos como pruebas nuevas.

El módulo de grafos añade prioridades por dependencias transitivas, dominadores y comprobaciones explícitas de puentes entre contratos. Pasaron casos de composición válida, puente faltante y entrada contradictoria. Las SCC siguen sin poder cerrar sus propios miembros ni producir capacidad circular ficticia. Las composiciones de prueba son locales/condicionales; no constituyen cierres completos Windows.

La continuación CFG hasta 512.000 instrucciones completó las colas de hipótesis disponibles: MSXML3 281.538, WIN32K 506.732 y DANIM 274.550 instrucciones en el recorrido de posibles punteros. Los límites directos y la hipótesis de puntero se mantienen separados. Las siete coincidencias internas a 0x66 y los cuatro patrones tabulares continúan apartados; terminar una cola finita no resuelve todos los caminos indirectos.

Pasaron **36 tests juntos** en `v65-tests-combined.log`, incluidos caché B y el nuevo modelo IMUL. Las comprobaciones ejecutables de los drivers matemáticos y diferenciales se documentan aparte de ese recuento de unit tests. No se utilizó otro solver independiente de Z3; Unicorn y el modelo de tokens aportan controles diferentes, con sus límites explícitos. No se inspeccionó una revisión confirmada del intérprete 86Box que explique físicamente el efecto del prefetch: la observación v64 del instrumental sigue siendo la evidencia disponible, sin nueva atribución causal en v65.

## Almacenamiento y recursos

Primera medida libre de v65: **{storage['initial_free_observed_bytes']/1e9:.3f} GB**. Última medida de este informe: **{storage['free_bytes']/1e9:.3f} GB**. Mínimo de la serie guardada: **{storage['minimum_observed_free_bytes']/1e9:.3f} GB**. Otros proyectos cambiaron el SSD simultáneamente; la diferencia global no se atribuye a este proyecto.

Crecimiento lógico inventariado: **{storage['session_logical_bytes']/1e9:.3f} GB**; máximo observado **{storage['peak_session_logical_bytes']/1e9:.3f} GB**. Cota conservadora sumando toda la RAM previa a su compresión, incluso sin haber coexistido: **{upper_peak/1e9:.3f} GB**, por debajo del objetivo aproximado de 5 GB. La contabilidad lógica no mide exactamente metadatos NTFS o fragmentación; se conserva margen amplio.

Treinta capturas ROM de 32 MiB: **{sum(r['original_bytes'] for r in samples):,} bytes → {sum(r['compressed_bytes'] for r in samples):,} bytes**, con SHA-256 verificado por descompresión antes de retirar la representación sin comprimir. Los mayores archivos nuevos son el único disco privado y los checkpoints CFG; están enumerados en `storage.json`. No se duplican dentro de ZIP ni se regeneran medios retirados.

Reserva mínima configurada: 10 GiB. Por debajo de 35 GiB se difieren imágenes/capturas grandes; a 25 GiB se difieren publicaciones costosas y se continúa con matemática/análisis de bajo consumo. Las ROM comprobaron espacio antes de cada captura. El crecimiento aproximado se limita a 5.000.000.000 bytes. Las demostraciones nuevas y los últimos ensayos reutilizaron memoria/copia privada; no se crearon más discos completos.

## Reproducción y pendientes

Fuentes pequeñas por contenido en `sources.json`; binarios, RAW y capturas se referencian por hash en su ubicación. La versión medida de la caché se conserva junto a la B. El wrapper exacto registrado en el checkpoint se conserva por hash, anterior al añadido del guardián SSD. Python 3.14 y las dependencias existentes del proyecto; no se descargaron medios ni se enviaron informes externos.

```powershell
python compare_profile_v65.py
python checkpoint_cache_v65.py
python server_timing_v65.py analyze
python use16_math_v65.py analyze
python analyze_windows_joint_v65.py
python -m unittest test_cache_v65 test_cache_v65b test_modular_v65 test_contracts_dxt_v64 test_lane_ssa_dxt_v64 test_dxt_timing_v64 test_dxt_lanes_v63 test_permutation_grammar_v62 test_dxt_v62 test_dxt_v61
python storage_v65.py monitor
python finalize_research_v65.py
```

Para búsquedas nuevas usar etiquetas nuevas (`baseline-r2`, `optimized-r2`); los resultados existentes no se sobreescriben. El perfilado completo se conserva y no hace falta repetirlo para leer el informe. Repetir una ROM requiere una etiqueta nueva o una copia de sus resultados ya verificados; los archivos comprimidos se recuperan en una ruta temporal únicamente cuando sea necesario. **No ejecutar preparadores históricos que esperen RAW retirados.** La copia privada actual conserva el problema de reinicio y no debe convertirse en referencia funcional.

La cola persistente distingue resultados ejecutados de obligaciones pendientes. Los próximos cierres de mayor valor son: recuperar una ejecución COM completa y ligada a bytes cargados, explicar el fallo de reinicio sin desactivar protecciones, vida útil de permisos/observadores de pila de DXT y entradas/lectores de código de los siete candidatos Server con evidencia directa. Ningún resultado ROM ni contrato local sustituye esos requisitos.
'''
    path=V64.parent/'INFORME-v65.md';path.write_text(report,encoding='utf-8',newline='\n');save('report.json',dict(path=str(path),sha256=sha(path),source_manifest='sources.json',integration_certificates=0,ISO_promoted=False))
    update('report','done',dict(path=str(path),sha256=sha(path)))
    print(path)
if __name__=='__main__':main()
