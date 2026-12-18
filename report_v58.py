"""Generate the Spanish v58 report from recorded outcomes, never from hopes."""
import ast,csv,hashlib,io,json,re,unittest,zipfile
from pathlib import Path
from investigate_boot_v58 import OUT
from recover_windows_v57x import R,O,FAT16
def read(p):return json.loads(Path(p).read_text(encoding='utf-8'))
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def main():
    atomic=read(OUT/'atomics/reachable-contracts.json');generic=read(OUT/'generic-compaction/result.json');compact=read(OUT/'compact-div/function-tests.json');preserve=read(OUT/'preservation.json');queue=read(OUT/'corpus/pipeline-progress.json');transfer=read(OUT/'generic-compaction/transfer.json')
    journal=read(OUT/'atomics/journal-IF.json');assert journal['helpers']==282
    milestone=read(OUT/'protected-am386-explorer/MILESTONE-VERIFIED.json')
    recovery=read(OUT/'checkpoint-cold-recovery.json')
    components=read(OUT/'checkpoint-component-results.json')
    xchg=read(OUT/'atomics/native-XCHG/comparison.json')
    xchg5=read(OUT/'atomics/native-XCHG/five-byte-contextual.json')
    child_drive=read(OUT/'child-drive/diagnosis.json')
    # Recorded outcomes of completed executions in this task; documentation does
    # not rerun emulation/tests or manufacture a new execution timestamp.
    extra_tests={name:dict(tests=count,passed=True,source_SHA256_at_report=sha(R/(name+'.py')),evidence=evidence) for name,count,evidence in [
        ('test_xchg_contracts_v58',7,'python -m unittest test_xchg_contracts_v58 -v; session 82712; exit 0; 7 tests in 0.320s'),
        ('test_image_compaction_v58',8,'Completed earlier in this task; eight image-adapter tests passed'),
        ('test_reachable_atomics_v58',9,'Completed earlier in this task; nine reachable-contract tests passed'),
        ('test_guarded_clone_v58',6,'Completed session 15223; six clone-guard tests passed')]}
    (OUT/'recorded-test-outcomes.json').write_text(json.dumps(dict(recorded_outcomes=extra_tests,new_test_execution=False),indent=2))
    boots=[]
    for folder in sorted((OUT/'windows').iterdir()):
        p=folder/'result.json'
        if not p.exists():continue
        b=read(p);logs=dict(b.get('guest_logs',{}));logs.update(b.get('checkpoint_probe_logs',{}))
        if (folder/'collected-probe-logs.json').exists():logs.update(read(folder/'collected-probe-logs.json')['logs'])
        if (folder/'disposable-disk-evidence.json').exists():logs.update(read(folder/'disposable-disk-evidence.json')['guest_logs'])
        processes=[x['name'] for x in b.get('processes',[])];passed=any('END V58 GRAPHICS PASS' in t or 'END V58 MIRROR GRAPHICS PASS' in t or 'END V58 MIRROR R2 GRAPHICS PASS' in t or 'GDI PASS' in t for t in logs.values())
        boots.append(dict(label=folder.name,classification=b.get('classification',b.get('status')),bugcheck=b.get('bugcheck'),Explorer=any(x.lower()=='explorer.exe' for x in processes),graphics_completed=passed,sustained_load_completed=any('END V58 SUSTAINED LOAD PASS' in t for t in logs.values()),guest_logs=logs,seconds=b.get('elapsed_seconds'),post_logon_seconds=b.get('logon_subsystem_observed_seconds'),frozen=b.get('stopped_snapshot',False),result_sha256=sha(p)))
    sessions=[]
    for f in (OUT/'runtime').glob('*-VGA-sessions.json'):
        b=read(f);hits=b['physical_exact_stub_observations']+b.get('pagefile_exact_stub_observations',[]);sessions.append(dict(label=b['label'],frozen=b['frozen'],states=[h['state'] for h in hits],all13=b['all_thirteen_match'],source_sha256=sha(f)))
    fs=FAT16(O/'native-functional-baseline/disk.img')
    try:ntdll=fs.content('/WINNT.1/SYSTEM32/NTDLL.DLL')
    finally:fs.close()
    (OUT/'compact-div/input-provenance.json').write_text(json.dumps(dict(NTDLL_SHA256=hashlib.sha256(ntdll).hexdigest(),source='Protected checkpoint; same path read by the function-test harness',test_source_SHA256=sha(R/'test_compact_div_v58.py'),supplemental_provenance_not_new_execution=True),indent=2))
    inventory=read(OUT/'corpus/inventory-extension.json') if (OUT/'corpus/inventory-extension.json').exists() else dict(status='NOT_COMPLETED')
    catalog=dict(version=58,scope='Windows 2000 experimental; continuation and reachable atomicity/automatic compaction extension',boot_results=boots,VGA_sessions=sessions,
      atomics=dict(sites=497,classes=atomic['classes'],normal_IF_and_stack_model=atomic['IF_normal_paths_proved'],journal_conditional_IF_invariant=journal['helpers'],real_reachable_NMI_DMA_counterexamples=0,MDL_removed=0),
      compact=dict(function_cases=compact['cases'],memory_traces=compact['memory_traces'],stopped_fault_contexts=compact['fault_cases'],generic_tests=generic['tests'],potential_bytes=2,certified_bytes=0,reused_bytes=0,v60_same_image_nodes=generic['v60_graph']['same_image_nodes']),
      corpus=queue,inventory=inventory,generic_projects=len(transfer['projects']),strict_preservation=preserve['status'],protected_Am386_milestone=milestone,cold_recovery=recovery,checkpoint_components=components,additional_tests=extra_tests,native_XCHG_contextual_candidates=xchg['contextual_flags_kill_candidates'],five_byte_XCHG_linear_candidates=xchg5['linear_overwrite_candidates'],child_fixture_diagnosis=child_drive['status'],production_promoted=False,ISO_changed=False,long_term_stability_certified=False)
    (OUT/'catalog-v58.json').write_text(json.dumps(catalog,indent=2))
    table='\n'.join('| '+b['label']+' | '+str(b['seconds'])+' | '+str(b['Explorer'])+' | '+str(b['graphics_completed'])+' | '+str((b['bugcheck'] or ['sin dato'])[0])+' |' for b in boots)
    state_table='\n'.join('| '+s['label']+' | '+str(s['states'])+' | '+str(s['all13'])+' |' for s in sessions)
    report=f'''# Windows 2000 v58 — resultados y ampliación de contratos

Estado: investigación experimental. No se promociona ningún componente ni se modifica una ISO. Las pruebas de arranque usan copias independientes y escritorios privados de 86Box que nunca se activan. Las referencias Strict y Performance permanecen separadas.

## Punto de control protegido del Am386

Se conserva un nuevo punto independiente en `protected-am386-explorer`, con disco SHA256 **832ec9db058ea049ccbea594c7442a6104cdfeceb21ff6b6bfec23d05f581d88** y RAM observacional SHA256 **9482f36a67fc87318eb82ea0916970871ba013b308b946628a2b90fb250ab287**. `MILESTONE-VERIFIED.json` acredita Explorer, estado **[1,1,3,1]** y **13 sitios activos en la misma captura congelada**. Incluye configuración, NVR y recuperación; los archivos están marcados de solo lectura. Esto protege frente a escrituras accidentales, no sustituye una copia de respaldo externa.

El registro inicial conservó honestamente la verificación simultánea como pendiente porque la página del estado estaba fuera de RAM. La certificación posterior, aditiva, la recupera del PAGEFILE.SYS de ese mismo disco detenido, valida el stub exacto y cada sitio. No sustituye el registro inicial ni mezcla capturas de arranques distintos. La PTE 0x00FC9080 sitúa el estado en el desplazamiento 0x00FC9EE0 del archivo de paginación. Se verifica esta interpretación para este NT5 concreto; no se exporta como certificado a otro núcleo.

El disco procede de una detención del emulador, equivalente a un corte de alimentación; **no es un apagado limpio ni un estado de máquina reanudable**. Se recupera mediante arranque en frío de una copia. La ejecución fuente observó 1.200 segundos sin STOP y llegó a Explorer, pero la sonda gráfica original no terminó: solo registró inicio y formato de pantalla. Se clasifica como prueba incompleta, sin atribuir la causa automáticamente al coste del instrumental o a VGA.

`checkpoint-cold-recovery.json` acredita posteriormente **dos recuperaciones en frío independientes**, de 1.440 y 2.370 segundos, ambas con Explorer y los trece sitios activos al finalizar. Se volvió a calcular el SHA del disco protegido y permaneció idéntico. El certificado es aditivo y limitado a recuperación y activación VGA; no convierte las sondas incompletas o fallidas en pruebas superadas.

## Pruebas gráficas y aplicaciones sobre copias

`checkpoint-graphics` y `checkpoint-applications` parten del SHA protegido y modifican únicamente el ejecutable de prueba de inicio. Los resultados definitivos y sus registros aparecen en la tabla y en `catalog-v58.json`. La sonda gráfica nueva cubre seis formatos, raster, StretchBlt, texto y reflejos horizontal/vertical/doble, con lectura por bloques y comprobaciones GetPixel puntuales. La sonda de aplicaciones ejercita la función aritmética, APIs de fecha, hilos, WaitAll, Interlocked, permisos de página, FILE_MAP_COPY y un proceso cmd hijo. La protección de solo lectura se consulta; no equivale a inyectar todos los fallos de página posibles. El tiempo esperando después de terminar una sonda no se contabiliza como carga sostenida.

La primera sonda de reflejos produjo `FAIL MIRROR_PIXEL` tanto en Am386 como en la ruta nativa WinChip. La revisión R2 mantiene el oráculo matemático y cambia el origen de la extensión negativa de 16 a 15, el último píxel del intervalo comprobado, añadiendo coordenadas diagnósticas. Los C, binarios y manifiestos anteriores se conservan. Los registros de R2 determinan qué formatos y carga terminaron realmente; no se atribuye el fallo inicial a los trece sitios modificados.

La copia de aplicaciones confirmó 5.999 casos de la función aritmética, fechas, concurrencia, WaitAll, permisos y COW, pero terminó con `FAIL CHILD_EXIT`. La investigación posterior encontró un error concreto del instrumental: redirigía a **C:**, mientras el volumen adjunto corresponde a **D:** y Windows está en **D:\\WINNT.1**. `child-drive/diagnosis.json` vincula la firma MBR `3df785b9`, el desplazamiento de partición 32256, MountedDevices y la cadena de redirección encontrada en RAM. C: corresponde al antiguo disco de cargador, ausente. El diagnóstico anterior también intentaba abrir su registro en C: y podía salir antes de probar el proceso hijo. Se conserva esa evidencia; no se atribuye a KERNEL32.

La revisión `child-drive` obtiene la unidad mediante GetWindowsDirectory y registra cada espera, código de salida y salida textual; compara handles estándar implícitos con handles heredables explícitos. Sus resultados definitivos se recogen por separado. Ninguna ejecución de este programa promociona automáticamente variantes aritméticas.

Ambos modos corregidos terminaron con código 0 y `V58_CHILD_OK`: **112.194 ms** y **92.491 ms** del invitado. GetWindowsDirectory confirmó D:\\WINNT.1 y GetLogicalDrives=8. La copia terminó a los **1.710 s observados sin STOP**, con Explorer y los trece sitios VGA activos. La prueba original usaba una espera de 120.000 ms; el diagnóstico registra hasta doce esperas de 10.000 ms, cuyo retorno puede demorarse por planificación. No se presenta como una comparación de latencia ni se atribuye retrospectivamente cada aspecto de CHILD_EXIT a una sola causa.

### Cierre de pruebas de componentes del Am386

`checkpoint-component-results.json` vincula los resultados detenidos, planes y ejecutables de prueba con el mismo SHA protegido y las verificaciones finales de VGA. Excluye de la aceptación los registros heredados del disco fuente. Los valores siguientes corresponden a **copias independientes**, no a una única ejecución ininterrumpida de toda la batería:

| Comprobación | Resultado registrado |
|---|---|
| Seis formatos 1/4/8/16/24/32, raster y StretchBlt | {components['graphics']['all_six']} |
| Reflejos horizontal, vertical y doble en cada formato | {components['graphics']['three_mirrors_each_format']} |
| Texto | {components['graphics']['text']} |
| Carga gráfica separada | {components['sustained_graphics']['completed']} — {components['sustained_graphics']['rounds']} rondas / {components['sustained_graphics']['guest_elapsed_ms']} ms del invitado |
| 5.999 casos aritméticos y fechas | {components['applications']['arithmetic_5999']} / {components['applications']['time_roundtrips']} |
| Concurrencia, consulta de permisos y COW | {components['applications']['concurrency']} / {components['applications']['permission_query']} / {components['applications']['COW']} |
| Proceso hijo corregido, ambos contratos de handles y marcador de salida | {components['applications']['corrected_children_passed']} |

La sonda gráfica combinada R2 agotó su ventana después de `TEXT PASS`; no obtuvo un PASS global. Sus fases completadas suman 56.320 comprobaciones según el código de la sonda, no un contador final impreso. La sonda separada de carga sí terminó con PASS y observó la copia durante 2.370 segundos sin STOP. No se presenta una prueba separada como si completara retroactivamente la ejecución interrumpida. Quedan abiertas aplicaciones externas más amplias, carreras de COW/fallos y estabilidad prolongada; no hay promoción.

## Arranque y VGA real

| Copia | Segundos observados | Explorer | Prueba gráfica completa | STOP |
|---|---:|---|---|---|
{table}

`windows/*/result.json` conserva procesos, códigos STOP, tiempos y texto de los registros de la aplicación. Un timeout no se cuenta como error funcional demostrado; una captura de `System` tampoco acredita escritorio. `post_logon_seconds` empieza al observar el subsistema de inicio de sesión, no Explorer.

| Captura congelada | Estado VGA | Trece sitios coinciden |
|---|---|---|
{state_table}

El Am386 alcanzó el estado `[1,1,3,1]` y los trece desvíos con indicadores 1. La captura inicial que mostraba cero coincidencias exigía leer la cabecera MZ: esa página estaba ausente. El inspector adicional conserva los fallos de página de lectura como datos y verifica el stub exacto, las direcciones de consulta y cada sitio desde los CR3 disponibles. No se modificó memoria de la VM para obtener ese resultado. La consulta observada apunta a WIN32K `0xA00B24EB`.

El control WinChip completó **51.712 comprobaciones de píxeles**: DIB de 1/4/8/16/24/32 bits, siete operaciones raster, cuatro alineaciones, StretchBlt y texto. Ejecutó 9.782 rondas de carga en 120.002 ms del invitado; se observó el subsistema de inicio de sesión durante 600 s. Es evidencia de componentes, no estabilidad prolongada ni una medida comparativa de CPU.

El control nativo posterior `control-combined-serial` completó la sonda R2: **56.320 comprobaciones de píxeles**, incluidos los tres reflejos, y **14.260 rondas / 180.009 ms del invitado**. Conservó `[1,1,5,0]` y los trece sitios en sus rutas nativas. La parte de proceso hijo de ese control aún contenía el error de unidad descrito arriba; no se cuenta como prueba de aplicaciones superada.

La BIOS del primer Am386 esperaba F1 por `D: drive failure`: la CMOS heredada declaraba un segundo disco inexistente. Tras corregirla en otra copia, NTLDR identificó archivos situados fuera del alcance CHS. Se generó una permutación biyectiva FAT16; se verificaron los contenidos y metadatos cortos de **9.350 archivos**, manteniendo entradas LFN. La primera versión omitía FONTS/INF; la ampliada sitúa los archivos prioritarios por debajo de 177.061.888 bytes. Cambia el tipo de partición 0x0E a 0x06 en la copia y conserva los bytes de código del cargador y del SO. No relaja ninguna política de importación.

En la placa 4DPS, DX2, DX4 y Am5x86 llegaron al núcleo y reprodujeron `0x7B / C0000034`. El parámetro identifica `\\ArcName\\multi(0)disk(0)rdisk(0)partition(1)`. La prueba DX2 con IDE ISA añadido también falla. Los servicios atapi/pciide están configurados como boot-start. La causa completa de enumeración/controlador sigue abierta; no se atribuye a VGA, que todavía no se había inicializado. La prueba adicional ami471 separa esa configuración de plataforma. Sus resultados exactos figuran en la tabla.

`storage/comparison-matrix.json` compara seis casos con hashes de HAL, VGA y controladores de almacenamiento, configuración, CMOS y hive. Los binarios comparados son idénticos. La lista de módulos se obtiene del núcleo exacto, verificando la referencia de MmGetSystemRoutineAddress en RVA 0xCF920 a la lista RVA 0x815C0 y sus enlaces. En todos los STOP 4DPS están cargados atapi, pciide, PCIIDEX y disk; VGA aún no. El hive en disco no equivale al estado PnP vivo sin vaciar antes del STOP. Faltan registros efectivos del chipset, recursos e inicialización del dispositivo. La placa ami471 quedó en checksum CMOS/F1, antes de cargar NT, y no constituye una alternativa de arranque validada. No se cambia VGA ni la restricción del cargador para resolver 0x7B.

La comparación adicional **486SP3G / Intel 420ZX / IDE ISA integrado**, con BIOS SHA `63c8a7cbb21c0d9d3e1799ec7453fac3cfbb31feef31140c93c03ef58833fcc6`, también quedó 600 s en `CMOS checksum error - Defaults loaded / Press F1`. El NVR histórico de origen estaba mayoritariamente a FF: no era una configuración ya inicializada. Corregir geometría y checksum estándar no inicializó las opciones extendidas de esa BIOS. No cargó NT y no demuestra resolución ni reproducción de 0x7B. El código Qt exacto desactiva la entrada de teclado ordinaria cuando registra Raw Input; por ello no se fingió validar F1 mediante mensajes de ventana. No se activó el escritorio privado ni se inyectaron escrituras en memoria del invitado.

`storage/cross-project-CMOS.json` compara también, solo en lectura, archivos 4DPS locales de NT4 y XP486. Registra diferencias byte a byte e identidad SHA; no importa su configuración ni sus certificados. La coincidencia de opciones CMOS no demuestra igualdad de registros PCI vivos, recursos o controladores de Windows.

## Atomicidad: 497 sitios y estados alcanzables

Se vincularon los **497 sitios** al núcleo reparado SHA256 `edab541dd609761620ae407d0275887203c9ea0a12f02e410ea77e6799dfa48e`; sus bytes desde 0x540 son idénticos al v41. El CSV [sites.csv](atomics/sites.csv) contiene los RVA; [reachable-contracts.json](atomics/reachable-contracts.json) conserva desensamblado completo, SHA de auxiliares, CFG, guardas y límites por sitio.

Clasificación real: **103 auxiliares con XCHG de memoria nativo**, **392 protocolos de memoria de varias instrucciones**, **2 auxiliares de registros**. Se decodificaron 495 CLI, 897 PUSHFD y 1.000 POPFD; no apareció STI ni prefijo LOCK explícito en esos cuerpos. XCHG de memoria conserva su mecanismo nativo aunque no lleve un byte LOCK explícito. La etiqueta histórica `bswap_block` incluye XADD/CMPXCHG y no permite deducir sus garantías.

El análisis acotado del CFG demuestra conservación de IF y equilibrio de la pila en los retornos normales modelados de **{atomic['IF_normal_paths_proved']} auxiliares**, bajo el contrato de no alias con el marco auxiliar. Los **{journal['helpers']} restantes** usan marcos de trabajo/journal: se regeneraron sus bytes exactos y se verificaron las escrituras al campo de banderas, la copia inicial y la publicación final. Z3 demuestra por inducción que la combinación de banderas aritméticas bajo la máscara 0x8D5 conserva IF. Este segundo resultado exige copia inicial sin fallo, no alias ni corrupción asíncrona; no certifica el resultado completo de ESP ni el desenrollado excepcional. Hay nueve regresiones específicas del primer analizador. No se suman ambas pruebas como si fueran un certificado uniforme de atomicidad.

No se observaron llamadas externas de sincronización ni accesos explícitos a IRQL en estos cuerpos; los CALL internos son anclas PIC. Esto no demuestra el IRQL de todos los llamadores. Se conservan las guardas existentes de CPU3/UP, TF, límites de página, PTE/PDE, permiso de escritura, COW, RAM ordinaria y alias con el marco. Detectar una constante de máscara no equivale a demostrar dominancia en todos los caminos.

Los contraejemplos generales NMI/DMA, escritura CAS obsoleta y observación de dos stores de 32 bits siguen siendo modelos arquitectónicos. **No hay una traza certificada de Windows que demuestre que esos intercalados sean alcanzables en un sitio concreto**. Tampoco hay cierre de propiedad de objetos, manejadores NMI, DMA, aliases y observadores externos para descartarlos en los 497 sitios. Se mantienen ambas distinciones: un modelo general no invalida automáticamente el auxiliar; una ejecución normal no acredita atomicidad bajo todos los observadores.

Para XP486 se investigó el subconjunto de objetos confiables de RAM ordinaria, residentes y de vida protegida, en UP, sin observadores asíncronos y con contrato de excepción/pila/código cerrado. Podría ahorrar creación y mapeo de un MDL cuando ya exista una garantía independiente de vida y acceso. **No se identificó un sitio real elegible ni se eliminó una operación MDL**. El backend `candidate_v3_memory_backend.py` examinado admite CS de Ring3 y PASSIVE_LEVEL, usa ProbeForRead, MmProbeAndLockPages con UserMode/IoModifyAccess, alias de sistema y SEH; el subconjunto de objetos internos del núcleo no pertenece a esa entrada. El propio archivo se declara borrador: no se presenta como una ruta general ya certificada. Una ruta futura debe conservar el tratamiento protegido general y rechazar el caso rápido antes de acceder al operando si falta una obligación.

CLI solo bloquea interrupciones enmascarables; no sustituye propiedad de memoria ni atomicidad de 64 bits ([Intel, CLI](https://intel.github.io/SDM/instruction/CLI.html)). Bloquear páginas exige comprobar el acceso y no estabiliza por sí solo la dirección virtual original ([Microsoft, MmProbeAndLockPages](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmprobeandlockpages)). No se han trasladado implementaciones ni certificados a XP.

## Comparación independiente de los 103 auxiliares XCHG

`atomics/native-XCHG/comparison.json` vincula cada cuerpo y sitio a sus bytes y SHA. La alternativa de seis bytes `89d0870139c0` (MOV EAX,EDX; XCHG [ECX],EAX; CMP EAX,EAX) conserva el resultado normal y las seis banderas aritméticas del bucle CAS de cinco bytes bajo memoria ordinaria estable. Necesita un byte adicional y no conserva automáticamente el contexto de EAX al fallar XCHG. La alternativa de cuatro bytes conserva las banderas de entrada, por lo que necesita un contrato contextual adicional. Hay **{xchg['contextual_flags_kill_candidates']} coincidencias** donde una instrucción posterior podría sobrescribir esas banderas; todavía no son sitios aprobados.

Ocho modelos SMT separan resultado normal, exclusión de agentes externos, IF y fallos. Las regresiones con bytes reales confirman el resultado normal, la diferencia de EAX ante una escritura prohibida y el cambio de IF con CLI sin restauración. PUSHFD/CLI/POPFD conserva IF en la salida normal solo bajo integridad y residencia de su marco; MOV bajo CLI necesita exclusión adicional de observadores no cooperantes. No hay mediciones nuevas de coste completo ni frentes de Pareto certificados para estas variantes. No se retiran las guardas de permisos, COW o residencia.

La propuesta nueva de **cinco bytes** `92870139c0` usa XCHG EAX,EDX; XCHG [ECX],EAX; CMP EAX,EAX. Los tres modelos Z3 demuestran que requiere EDX muerto en las salidas relevantes o EAX=EDX en todas las entradas; sin ese contrato hay contraejemplo. Se encontraron **{xchg5['linear_overwrite_candidates']} sobrescrituras lineales de EDX** antes de su siguiente lectura, todavía sin cierre de CFG ni entradas indirectas. Una regresión permanente muestra EAX/EDX intercambiados ante el fallo de memoria: el valor muerto al terminar no es automáticamente invisible en una excepción. No hay integración, ahorro de ciclos medido ni espacio certificado para estos sitios.

En los auxiliares actuales, CLI también protege frente a la planificación normal entre las comprobaciones de página y el acceso. Que el XCHG de memoria sea atómico no demuestra que se pueda retirar esa exclusión del resto del protocolo.

## Compactación automática e integración con el selector

### Adaptador de imagen completa

`portable_image_compaction_v58.py` exige SHA256 exacto, PE32 i386 y contrato de CPU. Agrega entradas exportadas y entrypoint, referencias HIGHLOW entrantes/salientes y evidencia explícita de referencias; devuelve la reconstrucción y las obligaciones pendientes, sin escribir una imagen. Ocho regresiones rechazan identidades incorrectas, referencias obsoletas, entradas eliminadas y dependencias de otra imagen. Los paquetes aditivos `portable-compaction-v58-r2` incorporan este método a los siete proyectos, sin offsets ni certificados. La capacidad de la sección de reubicaciones y la completitud de referencias siguen pendientes de demostración local.

El piloto KERNEL32 usa la imagen SHA256 `a910aad800e041dd4f25f5838db57de674b4ef449eac79c1b513fe28a0a50ce6`, función RVA **0x4D866–0x4DA5E**. DIV10 en **0x4D922** pasa de `8bd06bd2f603da4883f808` (11 bytes) a `29da8d1c1a4883f808` (9). La relación factible `EBX = 10*EAX + EDX` da UNSAT para diferencias en registros completos y seis banderas finales. La división original y #DE se conservan.

Se trasladan dos bytes a la izquierda las instrucciones posteriores, se recalculan saltos y CALL, los nueve destinos de la tabla fija **0x4DA5E**, y la ubicación de reubicación **0x4D932 → 0x4D930**. Se comprobaron tres bases de carga. La codificación DIV100 en **0x4D8A6** tiene **10 bytes**, tanto original como alternativa; la mención de nueve en el informe v57 era una errata documental y no un defecto del constructor anterior.

La función completa pasó **{compact['cases']} casos**, **{compact['memory_traces']} trazas de memoria** y **{compact['fault_cases']} contextos detenidos ante escritura prohibida**, en el modelo plano Unicorn. Se normalizan únicamente PC trasladados y escrituras tipadas de direcciones de retorno CALL; no se ocultan diferencias de direcciones efectivas ni de memoria. No acredita reanudación real de #PF, SEH de Windows, concurrencia o estabilidad.

`portable_compaction_v58.py` generaliza el mapa de instrucciones, entradas interiores explícitas, referencias absolutas/relativas, saltos directos y reconstrucción de bloques HIGHLOW por página, incluso al cruzar 4 KiB. Rechaza entradas eliminadas sin mapa, campos de reubicación reemplazados, solapamientos, desplazamientos fuera de rango y control relativo USE16 sin contrato segmentado. No ensancha saltos silenciosamente. Los reemplazos con control propio requieren un ensamblador local. Las referencias declaradas se recalculan automáticamente; su completitud sigue siendo una obligación del adaptador local.

El motor reprodujo exactamente el código del piloto y pasó **{generic['tests']} regresiones**. Está conectado al selector entero `closure_allocation.py`, al grafo `helper_dependencies.py` y al esquema local v60. **El grafo v60 no contiene nodos del SHA exacto de este KERNEL32**: se rechazó importar dependencias de otra imagen. El selector recibe el productor potencial con certificado nulo y obligaciones abiertas; selecciona cero acciones. Los campos distintos impiden confundir ahorro teórico, espacio certificado y reutilización.

| Región nueva | Potencial | Certificado | Reutilizado | Reducción del archivo |
|---|---:|---:|---:|---:|
| KERNEL32 0x4DA5C–0x4DA5E | 2 | 0 | 0 | 0 |
| Cuerpos auxiliares inventariados | no asignables por su tamaño | 0 | 0 | 0 |

El candidato compacto no se instala. Permanecen abiertos entradas indirectas, lecturas/copias/checksums del código, observación de retornos CALL, recuperación de excepciones y A/B repetido de la función completa. Los 36 bytes históricos de MSVCRT no se convierten en un certificado para KERNEL32 o el núcleo.

Se distribuyeron paquetes aditivos a **{len(transfer['projects'])} proyectos**: NT4, XP386, XP486, Server 2003 y Windows 98FE/98SE/ME. Cada adaptador verifica SHA del motor y contrato local de imagen, CPU, observables y excepciones; las pruebas rechazan otro proyecto y espacio sin certificado. No incluyen offsets, costes ni certificados de Windows 2000. NE/LE, fixups segmentados y consumidores reales requieren adaptación propia.

## Rendimiento, barrido y regresiones

Se conservan los 15 frentes de Pareto v57 (11 alternativas, cinco perfiles) con su procedencia original. Los ahorros medidos de ventanas PIT no se presentan como ciclos de la función compactada ni como mejora de Windows. No hay nuevas mediciones comparativas certificadas de esta compactación.

La base persistente se bifurcó conservando los **212 trabajos centrales anteriores**. Se detectó que 195 necesitaban el análisis SSA actualizado; 17 lo tenían. El presupuesto adicional de 312,826 s, con un trabajador y leases compartidos, dejó **18 DONE, 68 DEFERRED y 19.550 PENDING**, con 48 descubrimientos SSA frente a 43. Los ocho aplazamientos adicionales son límites de presupuesto, no pruebas negativas. La cifra de trabajos heredados y la de SSA actualizada tienen significados diferentes. No se atribuye frecuencia dinámica a prioridades estáticas.

El inventario Win9x adicional está en estado `{inventory.get('status')}`. El primer recorrido sin presupuesto se detuvo identificando únicamente su PID y comando; se sustituyó por caché persistente, cursor y presupuesto explícito. Los archivos inventariados no se convierten automáticamente en trabajos certificados.

Permanecen las regresiones de WaitForMultipleObjects/WaitAll, EAX y dirección efectiva en cada acceso, DIBENG como plantilla copiada, y SSA de versiones antiguas/actuales de aristas. En v58: diez pruebas SSA, 992 ejecuciones decodificadas de permutaciones con 24 consultas SMT, diez regresiones de aceptación, 17 del compactador y nueve del analizador IF. Las regresiones DIBENG trasladan el método y la obligación de lectura/copia, no sus offsets a NT.

## Conservación y reproducción

### Incidencia de capacidad del laboratorio

Hubo agotamiento de espacio del anfitrión al crear una copia y al guardar la captura final del control de reflejos original. Este último se clasifica HARNESS_ERROR; no es un STOP de Windows ni un resultado de estabilidad certificado. Las copias abortadas nunca arrancaron. Se archivaron hashes, registros, planes y recetas de controles desechables antes de retirar o reutilizar sus discos; se conservan los archivos `disposable-disk-evidence.json`, `disposable-disk-cleanup.json` y `disposable-disk-reuse.json` correspondientes. Los medios protegidos y las ISO no se incluyen en esa limpieza. Se pierde el estado mutable de esos discos desechables; sus recetas reconstruyen el punto de partida, no un estado final bit a bit.

`guarded_clone_v58.py` comprueba reserva antes y durante la copia, abre el origen excluyendo escritores, calcula su SHA y verifica la lectura posterior del destino. Una copia incompleta no puede arrancarse. La reutilización exige evidencia archivada y SHA del disco desechable, rutas confinadas a este laboratorio y ausencia de usuarios activos. La compresión NTFS intentada conservó el SHA lógico, pero la utilidad indicó cero archivos comprimidos; no se cuenta como recuperación efectiva de espacio. Las ejecuciones coincidentes con presión de almacenamiento no certifican rendimiento comparativo.

`record_closed_image_v58.py` conserva además SHA de los discos finales detenidos, resultados, planes y configuración en `final-image-identity.json`. Mantiene un handle que excluye escritores mientras calcula el SHA del disco; no cambia su contenido. Los discos retirados antes conservan su identidad en la evidencia de archivo correspondiente.

[preservation.json](preservation.json) confirma hashes nuevos de **112 artefactos Strict/históricos**, ISO activa, disco retenido, punto Explorer protegido v57, 29 archivos de configuración/NVR y ambos paquetes fuente v57. Ese punto v57 conserva SHA256 `9f099c52b270aab6ddb5ecd45c0ba970f58f82715cba0053461e480afe268ec6`; es distinto del nuevo checkpoint Am386. No se borraron ISO, referencias ni puntos protegidos, y no se modificaron los binarios de referencia. La retirada de discos desechables del laboratorio se documenta arriba.

Desde `C:\\Users\\user\\Downloads\\win2000-386-plan`, los comandos principales son:

```powershell
python audit_reachable_atomics_v58.py
python prove_journal_IF_v58.py
python -m unittest test_reachable_atomics_v58 test_portable_compaction_v58 -v
python generalize_compaction_v58.py
python test_compact_div_v58.py
python extend_inventory_bounded_v58.py --seconds 60 --files 500
python verify_preservation_v58.py
```

`prepare_chs_clone_v58.py --extended` exige una carpeta de destino nueva; no sobrescribe el checkpoint. `boot_profiles_v58.py` crea una copia por etiqueta y verifica el SHA de origen. Las etiquetas existentes no deben reutilizarse sin auditar el modo de continuación. Cada `plan.json` registra configuración, CMOS y binarios instalados; `inspect_vga_sessions_v58.py <etiqueta-del-informe>` lee la RAM congelada. `source-snapshot.zip` conserva esta revisión de los generadores y sus evidencias pequeñas.

Las ISO anteriores se regeneran exclusivamente mediante el paquete y las instrucciones ya conservadas en `documentation/maintenance-20261203`; no se generó ninguna ISO v58. Restaurar el laboratorio consiste en copiar el checkpoint protegido a una carpeta nueva, aplicar los cambios declarados y usar la configuración registrada. Ninguna prueba requiere activar el escritorio privado ni usar QEMU.

## Prioridades abiertas

1. Extender la estabilidad prolongada y las aplicaciones del Am386 desde su escritorio ya verificado; cerrar el bloqueo de almacenamiento de las configuraciones 486 antes de atribuirles validación gráfica. Inicializar y registrar CMOS válidas en las comparaciones de placa pendientes.
2. Construir cierre de referencias para el SHA local de KERNEL32, observadores de código y contratos de excepción; después medir la función completa y repetir A/B con configuraciones idénticas.
3. Cerrar restauración de ESP y excepciones de los marcos journal y demostrar propiedad/lifetime de operandos, NMI/DMA y fallos en sitios concretos. No aprobar un atajo MDL por un contraejemplo genérico ni por ausencia de fallos observados.
4. Vincular productores certificados a consumidores XADD/CMPXCHG mediante el grafo local y el selector. No gastar los dos bytes potenciales ni retirar selectores mientras haya lectores, rutas frías o dependencias vivas.
5. Reanudar el barrido por presupuesto y beneficio marginal después de liberar recursos de validación.
'''
    (OUT/'INFORME-v58-ES.md').write_text(report,encoding='utf-8')
    sources=sorted(R.glob('*v58.py'))+[R/'guest_graphics_v58.c'];sources=[p for p in sources if p.exists()]
    sources += list((OUT/'generic-compaction/shared-source').glob('*.py'))
    sources += list((OUT/'checkpoint-probes').glob('*.c'))+list((OUT/'checkpoint-probes-r2').glob('*.c'))+list((OUT/'child-diagnostic').glob('*.c'))+list((OUT/'combined-control').glob('*.c'))
    for name in ['load-child','load-child-r2','child-drive']:sources += list((OUT/name).glob('*.c'))
    sources += [p for p in (OUT/'windows').rglob('*.json') if 'vm' not in p.relative_to(OUT/'windows').parts and p.stat().st_size<1024*1024]
    sources += [p for p in (OUT/'protected-am386-explorer').rglob('*') if p.is_file() and p.suffix in ['.cfg','.nvr','.txt']]
    sources += [p for p in OUT.rglob('*') if p.is_file() and p.suffix in ['.json','.smt2','.md','.csv','.log'] and 'corpus/jobs' not in p.as_posix() and 'windows' not in p.relative_to(OUT).parts and p.name not in ['source-snapshot.json'] and p.stat().st_size<20*1024*1024]
    sources=list(dict.fromkeys(sources));archive=OUT/'source-snapshot.zip';records=[]
    with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_DEFLATED) as z:
        for p in sources:
            if p.suffix=='.py':ast.parse(p.read_text(encoding='utf-8'))
            name=p.relative_to(R).as_posix();z.write(p,name);records.append(dict(path=str(p),archive_path=name,sha256=sha(p)))
    with zipfile.ZipFile(archive) as z:
        for row in records:assert hashlib.sha256(z.read(row['archive_path'])).hexdigest()==row['sha256']
    (OUT/'source-snapshot.json').write_text(json.dumps(dict(path=str(archive),sha256=sha(archive),files=records,archive_verified=True),indent=2));print('V58 REPORT AND SOURCE SNAPSHOT VERIFIED',len(records),flush=True)
if __name__=='__main__':main()
