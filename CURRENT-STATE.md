# Windows 2000 Performance v67 — estado actual













Checkpoint del 10 de diciembre de 2026. Investigación prolongada autorizada. Instrucciones globales, de Descargas y del proyecto leídas; Performance/Strict y referencias protegidas conservados.













## Ahora mismo













**Sesión ampliada cinco horas por el usuario**; referencia de autorización11:36:52UTC, horizonte aproximado16:36:52UTC/12:36:52Caracas del10 de diciembre. Límites10GB/reserva25GB y referencias protegidas vigentes.

**Sin VM ni coordinador activo de run22. Interrupción del anfitrión confirmada**: último log09:07:56UTC; eventos de cierre/reinicio09:10/09:14 y otro reinicio planificado por TrustedInstaller09:17. PID22412 no existe (OpenProcess SYNCHRONIZE→87) y apertura exclusiva de lectura de WORK pudo realizarse. Falta `result.json` y certificado nativo final; no fabricarlos. La causa iniciadora del primer cierre no está acreditada por el evento posterior de TrustedInstaller. Evidencias `original-boot/run22/host-reboot-events-qualified.json` e `interruption-recovery-evidence.json`. Windows Update no se modificó; sus dos indicadores estándar de reinicio pendiente estaban ausentes en la consulta posterior.

**Run22 queda inconcluso**: frío72/72 filas conservadas en RAM y diario; caliente70/72 recibos durables válidos, cero fallos registrados, pero los cuatro QPC de cada fila caliente estaban en RAM bloqueada y no en el diario. No se recuperó esa matriz ni se certificó apagado/persistencia final. El diario frío75 registros/9600bytes y caliente71/9088bytes son íntegros; M222 existe y M223 falta. Diagnóstico de almacenamiento leído sin exigir limpio sólo para inspección, nunca referencia nueva; DLLs originales y estructura se conservaron. `postmortem-storage-and-journals.json`. El fallo A/A frío ya impide la admisión bajo la política fijada; no repetir la campaña para buscar aprobación.

Estado parcial preservado por CAS `v67-installed-crt-finite-cost-host-reboot-incomplete`; consultar su manifiesto antes de reutilizar WORK. La referencia6bd/v66 y el PASS controlado de run21 siguen independientes e intactos. Continuar investigaciones estáticas XCHG/entradas/MM durante la extensión; nuevas pruebas sólo con prerrequisitos cerrados y semilla cualificada.

**Run22, matriz fría completa**:72 filas, cero fallos, fases `[6,1,2]` y reinicio nativo. Ambas API fallan A/A en las dos cargas menores;262144 llamadas sí supera A/A en frío. Intervalos comunes fríos de ahorro en ticks/operación: _controlfp `[0,617527;0,978785]`, _control87 `[0,771568;0,869080]`. Son señales conservadas, **no admisión**: el criterio fijado exige las tres cargas y ambas API/frío-caliente. No cambiarlo ni repetir para buscar aceptación. Resultado parcial `original-boot/run22/cold-matrix-intermediate.json`.



El cuarto checkpoint de run22, fase6 caliente, fue válido antes de la interrupción. El flag measurement-quiet quedó true, **está obsoleto**: conservarlo como evidencia y consultar la recuperación/liveness, no duplicar coordinadores. `decide_installed_msvcrt_cost_v67.py 22` exige resultado completo y no debe usarse para inventar el cierre ausente.

**XCHG existente, trabajo independiente durante el reinicio**: `existing-XCHG-NtReadFile-readonly-callee.json` comprueba que IoGetRelatedDeviceObject y sus dos callees directos no escriben memoria fuera de la pila en las rutas ordinarias decodificadas. No borra sus efectos CLI/STI ni certifica excepciones; los otros cuatro callees/corredores siguen separados. No hay nuevo candidato ni parche de kernel.



Se reutilizó RAM conservada de run21 (hash/roundtrip verificados) para leer el tipo `File`: nombre, TypeInfoLength76, selector candidato en+0x80 igual0 y acceso1F01FF. `existing-XCHG-File-type-snapshot-witness.json` es **testigo, no prueba de asignador/permisos/COW**. La inicialización fuente en14AAFA/14AB31 y llamada14ACCD apunta al campo+0x20; falta ligar semánticamente copia/consumo en ObCreateObjectType RVA D7EA8 y ObCreateObject. La consulta siguiente se pospuso al activarse quiet; continuar sólo fuera de medidas, sin nuevas capturas ni VM.



**Run21 completo**: `INSTALLED_CRT_CONTROLLED_FUNCTIONAL_THREADS_CODEFAULT_TF_NATIVE_PASS`. Ambos códigos, misma DLL instalada0a94 y mismo proceso:516 casos de auxiliar/32 casos de API por variante, cuatro hilos de1024 iteraciones, dos fallos de ejecución recuperados con/sin TF; tres checkpoints `[2,4,3]`, cero fallos. Guardas de pila privada comprometida, ABI, contexto completo capturado, CW/status x87, wait/exit y bytes restaurados correctos. Apagado nativo de tres muestras HAL HLT/IF0/cero bugcheck y pantalla segura; FAT/BPB/hives/Autochk/SFC/48 archivos y tres DLL de sistema exactos. Diario12 registros/1536bytes válido.6006 nuevo ausente, opcional en el contrato histórico, diferencia conservada.







CAS21 verificado `v67-installed-crt-functional-codefault-tf-native-complete`, RAW394ba677d7c47288dcc2e038cf86c43db8790ad9913dd8ceb425e3bb636add05. Análisis `original-boot/run21/installed-msvcrt-functional-analysis.json`. Estado preservado por CAS. WORK fue restaurado de la semilla6bd, activado para22 y configurado waitstate1 con identidad/gates verificados; sin RAW adicional. No hay integración global o mejora temporal confirmada.







**Campaña ejecutada parcialmente como run22, interrumpida por reinicio del anfitrión**: `installed-msvcrt-timing`, consumidorSHAa5ffa8488b2e6cb4a5a58b891a23a3711678270b342bfa7905d408c21803090c. Una matriz finita de _controlfp/_control87 del instalado:16384/65536/262144 llamadas; seis A/A y tres ABBA/tres BAAB por carga, frío y reinicio nativo. Misma dirección y sitio de llamada, código/páginas residentes, prioridades verificadas/restauradas, CW/status nativos comprobados después del QPC final, sin debugger/TF durante medidas. Analizador y política fijados por hash; no repetir para buscar resultados favorables. El CRT privado08 continúa rechazado: no se trasladan sus offsets, costos ni admisión.







**Run20 terminó y está archivado**: seis fases `[6,1,2,6,1,3]`, cero fallos, reinicio y apagado nativos, Autochk/FAT/hives/SFC y persistencia correctos, evento6006 nuevo. Matriz finita:144 filas/576 intervalos, dos procesos, ambas alternativas separadas. **Resto10 y resto100 rechazados por rendimiento medido**: ninguno supera los controles A/A bajo la política fijada. Intervalos comunes de ahorro en ticks/operación:10 `[-0,050903;5,138428]`,100 `[-0,019287;2,180664]`. Todos los controles no temporales de la campaña pasan; no hay admisión ni ahorro útil de archivo/página. No repetir para buscar una medida favorable. Análisis `original-boot/run20/math-cost-analysis.json`.













CAS20 verificado `v67-math-finite-cost-native-complete-no-admission`; RAW `ddcb2dd394ee345bb1fb4671b6e0093c017f2835f21fe0dd633a316a06a65a76`. Estado20 preservado por CAS; WORK fue reutilizado mediante replay6bd verificado, activación del consumidor21 y configuración privada waitstate1; campaña terminada y archivada. Ningún RAW adicional ni DLL de disco cambiado.













**Línea actual: MSVCRT realmente instalado**, SHA0a94/286773bytes, auxiliarRVA1F14. Nuevo certificado `installed-msvcrt-adaptation-contract/contract.json`:11 consultas decididas, todos los256bits GPR y cinco flags aritméticos definidos equivalentes para argumentoDWORD completo; AF indefinido. Propuesta115bytes dentro de la asignación caliente original,39 instrucciones frente a60 del CFG original. No DLL de disco modificada, catálogo ampliado ni código global integrado. Las pruebas matemáticas y el dominio controlado de API/pila/recuperación/TF/concurrencia pasaron en21; generalización de contratos, costos y estabilidad de una integración global siguen separados. Rechazo temporal del CRT privado run08 sigue vigente.













**Avance estático nuevo del MSVCRT instalado**: auditoría PE/CFG de70407 instrucciones y búsqueda independiente de saltos cercanos: un único llamador externo directo `0x1EEB -> 0x1F14`; cero exports, punteros HIGHLOW o fixups sobre bytes cambiados, cero hits cercanos sin frontera identificada. Los66bytes fríos se conservan sin reutilización. No hay FPO embebido; PDB externo y entradas calculadas no certificados. `installed-msvcrt-entry-audit/audit.json`.











Composición de memoria:7 consultas decididas, proyección fuera de16bytes privados de pila y lecturas DWORD de argumento/retorno preservadas. La memoria privada final puede diferir: propiedad, ausencia de observadores y marco válido son condiciones explícitas, no garantías globales ya probadas. `installed-msvcrt-memory-composition/composition.json`.











La composición del llamador real reduce la diferencia de memoria restante: el CALL siguiente y dos PUSH obligatorios sobrescriben12 de los16bytes de spill eliminados. **Un DWORD privado puede seguir siendo diferente**; el control negativo SAT lo demuestra. `installed-msvcrt-caller-stack-composition/composition.json`. Se conserva la condición de privacidad, sin fingir igualdad de toda la memoria. El dominio de entrada soportado son las dos API exportadas y sus llamadas/retornos normales; saltos arbitrarios a PCs internos y PDB antiguo no añaden autorizaciones ni garantías.







**Run19 confirmó apagado/persistencia**: tres muestras coherentes HAL HLT/IF0/paginación/ring0, bugcheck cero, pantalla segura, FAT/BPB/hives/Autochk/SFC y48 archivos correctos; diario de114 casos y recibos históricos conservan hashes. No hubo6006 nuevo: el certificado histórico lo declara opcional, y se conservó tanto esa diferencia como la revisión del analizador adicional que lo exigía indebidamente. Resultado `NATIVE_FOLLOWUP_PASS_RETAINED_FUNCTIONAL_EVIDENCE`; no reescribe INCOMPLETE de17/18. CAS19 verificado `v67-native-followup-confirmed-retained-math`, RAW20d1a138fa548ea1ca09c50bc310a1cddd0f88ae9497cbb33b115bce6eef6098,19.729.981bytes nuevos comprimidos.













**Run18 sigue INCOMPLETE por un error introducido en la corrección del instrumental**: el archivo `video-observer-preflight.json` coincidía con `video-*.json`; tanto watcher como certificador lo escogieron y fallaron por falta de `device`. Dos checkpoints de trabajo original sin fallos; volumen limpio. CAS18 verificado `v67-native-followup-observer-name-collision`, RAW15aa23250ce518c206553db7bb12c4cca45426fe7bb6cf5b396f25d9adf77a1d. Se conservó todo y no se lo convirtió en certificado nativo.













Corrección: recibo `qualified-video-observer-preflight.json`, prueba de namespace con los metadatos reales conservados, aserción de que escribirlo no modifica el glob, y espera de la primera captura válida del watcher antes de consultar la carga. Herramientas v66 históricas intactas. La medición finita de KERNEL32 usa la confirmación nativa19 y las pruebas funcionales17 como prerrequisitos identificados por hash.













**Run17: funcional/depuración pasa, certificado nativo incompleto por instrumental**. Original y ambas alternativas:38 llamadas cada una,114 totales; cero diferencias, esperas/hilos0, ambos testigos y pasos TF correctos. Cuatro checkpoints `[2,4,5,3]` sin fallos; journal236 registros/30208bytes íntegro; FAT/hives/Autochk/SFC y DLL originales correctos, eventos6005/6006 frescos. El inspector inicial abortó con WinError299 al leer memoria host; no produjo video metadata, y el certificador final falló al indexar una lista vacía. Se conserva host `INCOMPLETE`, no se inventa el certificado ausente. Una observación HAL HLT/IF0 se conserva, insuficiente para el certificado de tres muestras/VRAM/bugcheck. CAS17 verificado `v67-math-functional-host-video-certificate-missing`, RAW c19191536483736520cf319fc7b5daebdf0234136ef7279e4121066df36c91b0.













La corrección usa un escaneo VGA coherente de la VM propia, siempre reanuda en finally, y el controlador espera los metadatos válidos antes del watcher/campaña. El escaneo tiene presupuesto10s y espera externa60s con recuperación del suspend de inicialización. Herramientas históricas v66 y resultado17 conservados. La guarda del primer marcador de confirmación detectó V003 ya existente antes de activar; se preservó ese preparado no ejecutado y se eligió P183 comprobado ausente. Ninguna prueba matemática se repitió por ello.













La campaña compara original, alternativa10 y alternativa100 por separado:37 casos más caso7 por variante, journal236 registros/30208bytes, testigos DR y un paso TF, cuatro checkpoints y apagado nativo. No contiene medidas temporales ni certifica concurrencia o reparación de fallos. Consumidor preparado SHA256 `863c00fb9c26305e4e873170ec3ad2b2db1bf148e171f798fb13a456356a4cf5`.













Las campañas17 y20 usaron únicamente en WORK el perfil de memoria medido de run16 (`cpu_waitstates=1`). La configuración principal protegida sigue con el valor por defecto. No hay nuevas optimizaciones de código admitidas o integradas todavía.













## Resultado nuevo: variación después del reinicio













**Run15 aprobado**, cuatro checkpoints sin errores, reinicio/apagado nativos, FAT/hives/Autochk/persistencia correctos. Prefetch del intérprete exacto86Box5.2: `[2,2,7,7]`. CPU caliente/fría de la calibración~1,47–1,48. La carga grande tuvo además demora transcurrida adicional (~1,55 en QPC/GTC). CAS `v67-prefetch-two-seven-native-complete`, RAW SHA256 `0ae28a5f81941a81ef4801f6bb9b9e9dfa760d2e706f9b3c54c0a26f575acf69`,19.563.830bytes nuevos comprimidos.













**Run16 aprobado**, mismos RAW inicial y ejecutable invitado; sólo cambia `Machine.cpu_waitstates=1`. Prefetch `[2,2,2,2]`; CPU caliente/fría `[1,000;1,000;1,005137]`; QPC/GTC~0,999–1,007. El frío conserva sus costos dentro de0–0,172%. Cuatro checkpoints sin errores, reinicio/apagado nativos y volumen/persistencia correctos. Decisión predeclarada `CONTROLLED_CONFIG_REMOVES_MEASURED_WARM_SLOWDOWN`; auditoría del vínculo y selector exacto5.2 aprobados. CAS `v67-waitstate-control-stable-native-complete`, RAW SHA256 `1bd02f5cb51c2bd218ac538970d030ba7eaca70642e2bbb740b6e230c8977d50`,18.565.301bytes nuevos comprimidos.













Esto demuestra el efecto controlado de una opción del emulador sobre esta calibración. No es un ahorro del código de Windows, una comparación completa del escritorio, una certificación física ni una promoción de referencia. El árbol local5.2 sugiere una diferencia de orden entre limpieza de flags de caché y actualización de waitstates; no está probado que todo ese árbol sea el de esta compilación. No repetir el control aprobado sin evidencia nueva.













## Referencias conservadas













- v66 histórico inmutable e0a86b...: `reports/performance-v59/windows/v65r2-consumer-b2/vm/disk.img`. No conectar ni modificar. Conserva la evidencia de un clúster WIN32K sobrante que el nuevo control detecta.






- Semilla derivada reparada6bd3e45f15b5b9c783780dcdfd7a22d838772188804f3fbbf405b28485d1fc35, descriptor `reports/performance-v67/qualified-working-reference.json`. Corrección de12bytes FAT/EOF, ningún cambio nuevo de código. CAS y replay de cfg/NVR verificados.






- **Run13 cualificó estabilidad posterior a reparación**:602117/604592ms de carga del invitado,725/287 rondas, cuatro checkpoints sin errores, animación23/39 estados muestreados, reinicio/apagado nativos y persistencia histórica/nueva exacta. Certificado `consolidated-reference-qualification.json`; CAS03228fff8debc794459fcd0a05adb9c6ab8fdba2c6e9cbcd1f60f37862e3b1f7.






- Una sola copia mutable: `reports/performance-v59/windows/v67-working/vm/disk.img`. Reutilizar sólo después de cierre y archivo CAS verificados.






- Exacto86Box5.2 SHA3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9; Am386DX40/32MiB/387, V66KRNL200ms, sin NOGUIBOOT. Animación, Autochk y SFC habilitados. Strict, ISOv43, v62 y demás referencias protegidas intactos.













## Decisiones y obligaciones













| Línea | Resultado actual |






|---|---|






| MSVCRT, run08 | Ambas API reales y cierre nativo aprobados; decisión finita: sin admisión temporal ni reducción útil de archivo/página. CRT privado267536B distinto del instalado286773B; no trasladar offsets ni pruebas. |






| CRYPT32, run09/11 | El negativo09 de precondición se conserva. Run11 con almacén legítimo pasó comprobaciones funcionales/controladas, recuperación y depuración en dos procesos; falló admisión temporal A/A/crossboot. No integración ni aprobación global. La nueva explicación del estado del emulador no revoca automáticamente ese rechazo. |






| KERNEL32, run10/12/17 | Run10 salió antes del checkpoint, estado exacto desconocido; no atribuir causalidad a RF. Run12 original aprobó37 casos, ambos sitios/caso7, divisiones testigo, journal y apagado nativo. Run17 funcional/depuración aprobado y run19 confirmación nativa/persistencia aprobada con6006 opcional ausente. Run20 finalizado: ambas alternativas rechazadas por rendimiento, sin integración. Concurrencia/fallos globales no certificados; no repetir el costo finito para buscar aprobación. |






| XCHG existentes |23 sitios,21 convergencias condicionadas; todos conservan original. Un sitio0xAAB4B se vinculó al flujo normal de NtReadFile y objeto tipado+0x44;458 instrucciones, cinco llamadas opacas. r2 comprueba entradas directas del bucle y ausencia de exports/punteros HIGHLOW en la ventana. Faltan entradas indirectas/excepciones, callee/MM/permisos, atomicidad/observadores, costos e integración. |






| CPU486, run14 | DX2 bloqueado antes de Windows por firmware con prompt F1. Cierre normal deliberado, no fallo del kernel. Los cuatro checksums NVR ya eran válidos; al cerrar sólo cambiaron segundos/minutos. RAW sin cambios. CAS3b2cf56dd3ba02a174deac36cf191e6328fb6b01eb1be4f7dcf5360428ae57bd. DX4/Am5x86133/160 preparados, no ejecutados; no certificación física. |






| Animación/#UD |200ms permanece funcional;50ms conservado. Estados VRAM muestreados no equivalen a callbacks/FPS/costo DPC. Frecuencias #UD históricas no son operaciones completadas ni reintentos identificados. |













No ampliar catálogos. Campaña temporal20 cerrada y originales retenidos. Priorizar el contrato específico del MSVCRT instalado, sin trasladar offsets, costos o admisiones del CRT privado. Una primera integración requiere cerrar sus obligaciones; no crear una variante acumulada sin admisiones individuales. Mantener independientes firmware486 y comparación con emuladores posteriores.













## Composición matemática durante run17













Resultado `THREAD_LOCAL_AND_TRANSPARENT_RESUME_COMPOSITION_PASS_CONDITIONAL` en `remainder-composition-r2/composition.json`. Se verificaron por hash los certificados v66, la conmutación del estado privado de dos hilos y21 cortes de reanudación transparente de ambas versiones. Reutiliza las equivalencias retenidas; supone que el manejador preserva el estado y reanuda la instrucción modificada. No certifica todavía la recuperación o concurrencia reales de Windows ni costos/integración.













El intento inicial que combinaba aritmética y arrays devolvió UNKNOWN con presupuesto15s. Se conservó íntegro en `remainder-composition/uncertified-attempt.json` y no se contó como prueba. r2 usa una descomposición distinta con los lemas retenidos; no aumenta el timeout ni revoca un rechazo de memoria.













## Aplicabilidad del mapper MSVCRT instalado













`msvcrt-return-map-bridge-r2/result.json`:65536 entradas16bits terminadas, cero diferencias de EAX entre instalado0a94/RVA1F14, privado original10b7/RVA40DC y alternativa670f/RVA40DC. Los tres streams de retorno tienen SHA93aa8a034949106e449d11f542ce790d8d1980963353b0ecabf40061e517447b. Simulación Unicorn de funciones sobre imágenes exactas, sin nueva VM ni modificación de DLL.22,17s durante la espera posterior al benchmark frío.













Ese puente por sí solo sólo prueba el mapa de retorno. Los certificados posteriores `installed-msvcrt-value-contract` y `installed-msvcrt-adaptation-contract` añaden el argumentoDWORD simbólico completo, ABI y registros/flags de retorno; entradas, memoria y costos reales siguen abiertos. No traslada offsets ni la admisión; rechazo temporal privado run08 vigente. El primer intento falló en la importación de constantes de Unicorn antes de emular; fuente/error conservados en `msvcrt-return-map-bridge/setup-failure.json`.













## Recursos y continuidad













Último inventario completo después de archivar run21: espacio libre330.620.407.808bytes; inicial149.088.296.960bytes. Crecimiento neto y máximo **muestreado**2.018.201.600bytes, bajo el límite10GB; reserva operativa25GB. Los cambios del espacio libre incluyen otros proyectos. No es un pico continuo ni una medición final de sesión. Mantener muestreos; no crear RAW completos adicionales ni descargar/regenerar medios.













Cada caso está en `reports/performance-v67/original-boot/runNN`. Manifiestos/sidecars en `slot-archives`; checkpoints previos comprimidos con roundtrip y hashes en `checkpoints`; interrupciones en `INTERRUPTIONS.md`. Se conservaron negativos01–06,09–10 y14. El fallo de parser en preparación16 ocurrió antes de modificar cfg/lanzar VM y quedó documentado; no se repitió el restaurado.








## 2026-12-12 23:46 UTC · v67 / sesión de 30 minutos

Leídas instrucciones globales y locales. Verificado checkpoint previo. En reports/performance-v67/session-30m/allocation-r2 se resolvieron 10 consultas del tamaño y cotas de Busy bajo hipótesis. Siguen abiertos vida del objeto, recuperación y coste. Próximo paso: contrastar helper activo con compactación y PIT aislado. Sin cambios operativos ni reinicio de run22.


## 2026-12-12 23:53 UTC · v67 / sesión de 30 minutos

PIT aislado completo. Dos perfiles, 384 registros y dos órdenes. Rutina AAB4B de 287 a 281 B con comprobaciones retenidas, 256 accesos normales y 1024 salidas alternativas equivalentes en Unicorn. Medianas de ahorro cercanas a 8 ciclos Am386 y 2 DX2. PUSH ESP en QPC tiene divergencia de EAX. Próximo paso: probar composición, concurrencia y mapeos. Ningún cambio en Windows.


## 2026-12-12 23:59 UTC · v67 / sesión de 30 minutos

Dos pares nuevos ligados a RAM run21 cp3. ObfDereferenceObject 4E8E9 y CompareExchange 64250, 7 y 18 bytes potenciales. 2048 pares Unicorn completos con igualdad de trazas, 384 registros PIT en dos perfiles. Am386 ~4/10 ciclos y DX2 ~2/5. Siguiente: falsación de supuestos de pila y de temporización, excepciones y evidencia de páginas. Sin integración.


## 2026-12-13 00:10 UTC · v67 / sesión de 30 minutos

Fin de la sesión del 12 de diciembre. Informe SESSION-W2K-386-30MIN-FINAL.md. Siete bancos 86Box finalizados, 1344 bloques. CAS 64250 (18 bytes, 10 ciclos Am386) y XADD S 4E8E9 (5 bytes, 4 ciclos Am386) prioritarios en laboratorio. XADD F diverge en seis marcos PDE y S conserva los 30 ensayados. Próximo paso: contratos de excepción y sincronización en Windows. Sin integración, discos verificados, run22 incompleto conservado. La extensión del 10 de diciembre venció.


Actualización de limpieza solicitada el 14 de diciembre de 2026: conservar como único RAW del banco Windows 2000 el más reciente reports/performance-v59/windows/v67-working/vm/disk.img (c6e3ad80), campaña run22 incompleta, y la ISO v43. Se retiraron seis RAW antiguos después de verificar el contenido completo de sus CAS. Esta decisión sustituye la retención RAW de v62 y v66. La referencia reparada 6bd3e45f y los estados e0a86bbe y 71bd4ea0 siguen recuperables por CAS, con cfg/NVR. Consultar documentation/maintenance-20261214-latest/RESTAURAR.md y plan.json. No ejecutar preparadores históricos contra rutas eliminadas ni recrear medios automáticamente. Evidencia, fuentes, capturas, PAGEFILE.raw, DXTMSFT y otros proyectos conservados.


## Mantenimiento de checkpoints — 15 de diciembre de 2026

Compresión transparente de 16 JSON de XP con respaldo independiente verificado; Windows 2000 ya tenía comprimidos los 221 manifiestos grandes revisados. Sin retirar checkpoints ni cambiar sus bytes, fechas, rutas, CAS, sellos o referencias funcionales. Consultar RESTAURAR-CHECKPOINTS-20261215.md y ../WIN2000-XP-CHECKPOINT-CAS-20261215/RESTAURAR.md. Los resultados y obligaciones de investigación anteriores no se recertifican.
