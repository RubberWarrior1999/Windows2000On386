# Reproducción y recuperación de v59

Estos procedimientos reconstruyen pruebas experimentales; no modifican la ISO ni conceden autorización de integración. Ejecutar desde `C:\Users\user\Downloads\win2000-386-plan`. Antes de repetir, verificar las identidades del informe y reservar espacio. Los ejecutores crean un escritorio privado de 86Box sin activarlo. Nunca reutilizar una carpeta de resultados existente para ocultar un intento previo.

## ISO y checkpoint elegidos

La referencia sigue siendo v43 y el disco funcional protegido de Am386. No es necesario regenerar una ISO para repetir estas pruebas. La guía de recuperación es `documentation/maintenance-20261204/REGENERACION-Y-LIMPIEZA.md`; el paquete exacto se conserva en `documentation/maintenance-20261203`.

```powershell
python .\documentation\maintenance-20261203\iso_recovery.py verify --revision 43
```

La verificación reconstruye el flujo sin guardar otra ISO. Para una regresión que requiera una revisión anterior, usar `restore` con un destino nuevo y comprobar su hash; no sobrescribir v43. El paquete cubre únicamente las revisiones enumeradas por `iso_recovery.py list`.

## Arranque y carga combinada

Comprobar `reports/performance-v59/storage/am386-checkpoint.json` y todos sus objetos CAS. La materialización valida cada bloque y el SHA-256 completo, crea un archivo disperso independiente y rechaza sobrescrituras. No editar el checkpoint protegido.

```powershell
python .\run_perf_checkpoint_v59.py --label am386-repeticion-01 --seconds 4200 --post-seconds 3900
python .\attest_checkpoint_v59.py am386-repeticion-01
```

El primer comando instala únicamente la sonda archivada en la entrada de Inicio de la copia. Su manifiesto está en `reports/performance-v59/probe/manifest.json`; no recompilar y atribuir al nuevo ejecutable el hash histórico. Los seis formatos no están activados en esta sonda; texto, carga BitBlt/StretchBlt, dos trabajadores COW/Interlocked y SORT/COPY son su alcance.

La segunda orden exige un resultado detenido con Explorer, ausencia de bugcheck y logs PASS; cruza las identidades del núcleo, KERNEL32 y VGA, recupera páginas únicamente bajo el contrato exacto y verifica el estado `[1,1,3,1]`, trece saltos y trece banderas. Conserva la PAGEFILE capturada comprimida y verificada. La captura detenida se obtiene al suspender el hijo antes de leer RAM y cerrarlo sin reanudarlo. No es una imagen de VM reanudable.

En `am386-combined-resume`, esa atestación **debe fallar** porque NTOSKRNL cambió en disco. No relajar sus hashes para obtener PASS. `RUNNING-KERNEL-SITES.json` identifica por separado los 497 auxiliares de la captura RAM; `KERNEL-DRIFT.json` y el archivo final identifican v19 en disco. `observe_drift_v59.py` es un diagnóstico, no una aprobación sustitutiva.

## Investigación de persistencia

Conservar `windows/am386-combined-resume/PINNED-PERSISTENCE.json` y su disco de solo lectura. No arrancar directamente esa copia ni el checkpoint protegido. Los inventarios en `persistence/source-inventory` y `persistence/iso-inventory` identifican las fuentes exactas; la ISO se abrió solo para lectura, sin montarla.

`build_sfc_trace_v59.py` genera un SFC de instrumental con política original, y `test_sfc_trace_v59.py` comprueba sus 45 sitios en tres bases y dos resultados nativos: 270 casos. La revisión inicial fallida se conserva y no se instala. `run_sfc_trace_v59.py` materializa una copia independiente, instala exclusivamente SFC de trazado y la sonda combinada. Rechaza destinos existentes. `resume_sfc_trace_v59.py` identifica el único reintento preparado: tampoco admite repetir una salida existente. Versionar etiquetas y destinos explícitamente para nuevas pruebas; nunca borrar evidencia para reutilizar un nombre.

La creación de un escritorio privado puede requerir permisos fuera del sandbox. Si falla con error 5 antes de crear el proceso, clasificarlo como fallo de instrumental. No utilizar una ventana visible como sustitución. `capture_sfc_trace_ram_v59.py` solo se emplea con PID y ruta de configuración del hijo comprobados; suspende, lee y reanuda inmediatamente. Las capturas intermedias se distinguen del cierre final.

La DLL de trazado crece y puede reubicarse: en la primera captura se observó SFC a `0x170000`, junto a NDdeApi en `0x769A0000`. El observador inicial de base preferida no acredita ausencia de eventos. `decode_sfc_trace_pagefile_v59.py` utiliza la lista de módulos de Winlogon y el PAGEFILE del mismo disco detenido. No inventa páginas de prototipo ni de transición. Una lista vacía o un búfer inaccesible no absuelve a ningún proceso.

Para regenerar una corrección futura deberán concordar el kernel instalado, cachés y CAB de recuperación, además de la política selectiva que se llegue a validar. Todavía no existe una receta certificada para promover esa corrección: hacen falta atribución del escritor, control sin instrumental, carga prolongada y varios reinicios. No desactivar globalmente SFC ni reutilizar automáticamente la política histórica v18/v19.

La hipótesis selectiva ya preparada está en `persistence/source-aligned/manifest.json`. `build_kernel_recovery_source_v59.py` extrae los 158 miembros del CAB original de WINNT.1, sustituye únicamente NTOSKRNL por `reports/performance-v57/extension/windows-recovery/kernel-source.exe`, recomprime con el DDF y vuelve a extraer todo. Exige el hash `edab541d…` y comprueba que los otros 157 miembros son idénticos. El CAB archivado es `c57b0aeb…`. Para repetir la construcción, usar una salida nueva versionada; la compresión incorpora metadatos y no se promete el mismo hash binario en otro entorno. La equivalencia de miembros debe comprobarse de nuevo. El manifiesto de construcción conserva el estado histórico «no instalado»; `windows/am386-source-aligned-reboots/plan.json` documenta su instalación posterior exclusiva en laboratorio.

`test_recovery_source_reboots_v59.py` crea una nueva copia desde el CAS protegido y hace tres encendidos acotados, con SFC original y sin tocar la ISO. Los destinos existentes se rechazan. Su opción `--resume` solo continúa una serie incompleta después de comprobar identidades y el SHA-256 completo contra el último disco archivado. Recarga `boot_86box_private_v14` en cada vuelta porque el harness histórico sustituye su función por código generado. No repetir una serie completada ni tratar una captura detenida como apagado limpio.

`close_persistence_evidence_v59.py` conserva discos, RAM y PAGEFILE de los ensayos cerrados, además de los resultados separados. `attest_running_kernel_v59.py --runtime <etiqueta>` compara los 497 cuerpos completos con la fuente reubicada, sin inventar el contenido de páginas ausentes. `audit_sfc_initialization_v59.py --final` registra las páginas no disponibles como tales. Las siete regresiones de `test_sfc_pagefile_v59` siguen rechazando PTE de transición en el lector estricto.

El modo explícito `decode_sfc_trace_pagefile_v59.py perf-v59-am386-sfc-trace-long --transition-forensic` produce **otro archivo diagnóstico**, nunca sobrescribe `SFC-TRACE.json` y no otorga certificados. Comprueba marcador, PID, secuencia y RVA del llamador sobre una lectura física acotada, pero no demuestra todavía propiedad del PFN. La traza larga encontró dos aperturas y dos cierres de un nombre relativo NTOSKRNL por Winlogon; falta resolver el directorio y observar el reemplazo. El global de inicialización fue cero en la captura corta y uno en el diagnóstico largo: no usar el cero temprano para afirmar que SFC quedó desactivado permanentemente. Cinco regresiones nuevas verifican la separación del lector estricto, rechazo de prototipos y límites físicos, virtuales y entre páginas; las doce pruebas del módulo pasan, sin convertir la lectura forense en certificado.

Se conserva también `persistence/ntdll-trace-staged`: seis entradas nativas con 36 pruebas simuladas de ABI, sin ensayo invitado. No instalar esa DLL en referencias ni asumir que su cambio de tamaño, las llamadas directas INT 2Eh, los handles duplicados o los estados informativos estén certificados. La continuación debe validar su propio control si se utiliza como trazador alternativo.

El suplemento `sources-persistence-20261205.zip` y su manifiesto conservan las herramientas, informes, metadatos de capturas, ASM, DLL instrumentales y el CAB selectivo exacto. Se verificó cada entrada al releer el ZIP y se mantuvo intacto `sources-final.zip`. RAM, PAGEFILE y discos quedan en sus archivos comprimidos y CAS separados; el suplemento no es una distribución autónoma de Python/86Box ni una ISO nueva. `persistence/protected-final-verification.json` registra la comprobación SHA-256 completa final de v43, el checkpoint v58 y la copia Am386 del fallo.

`archive_perf_cases_v59.py` archiva únicamente las ocho etiquetas originales de esta continuación. Para una repetición nueva, añadir su etiqueta explícitamente después de revisar su resultado. `capture-archive.json` y `deduplicated-storage-v59.json` permiten verificar el estado final exacto donde estén presentes. La conservación de RAM/PAGEFILE no sustituye el manifiesto completo del disco.

## Placas alternativas

```powershell
python .\perf_platform_v59.py dx2-4dps-observe --suffix ports-repeticion-01
```

El nombre con `ports` activa observaciones pasivas SiS e IDE. Solo el proceso hijo creado por la prueba es suspendido para capturarlas. La configuración, fuente CMOS y hashes quedan en `plan.json`; las observaciones del núcleo y del STOP se separan. La lectura IDE actual admite los tipos sombra 5 y 6 definidos por 86Box, que las primeras versiones rechazaban. Las versiones usadas por esos intentos se conservan junto a sus resultados.

Los ensayos SP3G F1, CMOS fría y DEL son experimentos BIOS fallidos, no configuraciones certificadas para arrancar Windows. El anillo BIOS no reproduce todos los efectos de IRQ1. No introducir valores supuestos ni modificar VGA para resolverlos.

## Regresiones y pruebas formales

```powershell
python -m unittest test_perf_flags_audit_v59 test_perf_reference_closure_v59 test_perf_context_ssa_v59 test_perf_pagefile_v59 test_perf_storage_v59 test_image_compaction_v58 test_portable_compaction_v58 test_perf_flag_synthesis_v59 -v
```

La continuación ejecutó primero los siete módulos iniciales (54 pruebas), y después el módulo nuevo de flags/pila (cuatro). El comando conjunto permite repetir los 58 casos. Los resultados SMT2 de `atomics/flag-elision-r2` son fixtures ligados por hash, no supuestos certificados de integración. SAT y UNKNOWN no se convierten en equivalencia.

Los generadores `perf_flags_audit_v59.py`, `perf_context_ssa_v59.py`, `perf_compaction_closure_v59.py` y `perf_flag_synthesis_v59.py` contienen rutas de salida versionadas. Para volver a generarlos, preparar un destino nuevo revisado; conservar los resultados anteriores. `catalog_perf_v59.py` solo vuelve a exportar el catálogo a partir de las evidencias existentes.

## Medidas PIT y fallos

Las ROM y contratos están en `atomic-PIT` y `atomic-faults`; los resultados brutos están en `reports/perf-v59-XCHG-*`. `evidence-archives/manifest.json` identifica las copias comprimidas completas. El ejecutable exacto de 86Box debe coincidir con el SHA-256 del informe.

`dispatch_perf_roms_v59.py` utiliza un trabajador y arrendamientos compartidos. Rechaza logs existentes. Para repetir medidas, versionar primero las rutas de salida de ROM, logs y capturas en una copia del ejecutor; no borrar los resultados previos ni hacer pasar una recolección nueva por la original. Los resúmenes se producen con `perf_xchg_pit_v59.py summarize` y `perf_xchg_faults_v59.py summarize`, sobre la serie correspondiente.

Los deltas son de secuencias bajo contratos explícitos y preparación común. No son costes de auxiliares completos protegidos, medidas de hardware físico ni mejoras A/B dentro de Windows.

## Corpus persistente

```powershell
python .\corpus_resume_v59.py --seconds 300
```

Continúa la base v59 existente, con un trabajador y presupuestos progresivos. No volver a ejecutar `--prepare`: esa opción crea el fork inicial y exige un directorio inexistente. El dispatcher exclusivo evita dos escritores sobre la misma cola. Los modelos y contratos forman parte de la identidad de caché; si cambian, los resultados anteriores no se reutilizan como pruebas nuevas. La prioridad actual es estática; no hay perfil de frecuencia inventado.

## Retirada de discos privados

Antes de retirar una copia: cerrar el proceso, verificar el resultado detenido, conservar logs, RAM/PAGEFILE necesarios y comprobar su archivo CAS. **El marcador PINNED-PERSISTENCE prevalece: conservar también la copia Am386 final por petición expresa del usuario.** No ejecutar la retirada de esa evidencia ni de los nuevos ensayos de persistencia durante la investigación. No detener procesos ajenos ni borrar medios de otros proyectos. Verificar de nuevo SHA-256 del checkpoint y de v43 tras cualquier limpieza autorizada. Los bytes lógicos retirados se informan separados del espacio físico realmente liberado.
