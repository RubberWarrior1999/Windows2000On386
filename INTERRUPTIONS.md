# Interrupciones y resultados inconclusos — Windows 2000 v67

## run01 y run02

El primer controlador comprobó demasiado pronto la asignación de RAM. Su limpieza inicial no confirmó el cierre; una consulta no elevada tampoco veía el emulador elevado. La afirmación inicial de cierre fue corregida en los artefactos. Se recuperó la misma VM sin duplicarla. Run02 fue rechazado por deriva del hash antes de lanzar otra VM. El seguimiento tardío conservó un checkpoint funcional y tiempos de `_controlfp` con observador activo; son diagnósticos, no ganancia admitida.

## run03

El consumidor salió con código96 al rechazar un retorno no cero de WaitAll; no guardó ese retorno exacto. El posterior control mostró que3 es éxito válido. Es compatible con el mismo error de predicado, pero no demuestra retrospectivamente el valor de run03. Cierre diagnóstico, sin certificado nativo. Disco y resultados archivados por CAS.

## run04

Cuatro hilos terminaron65536 iteraciones y hashes correctos. WaitAll devolvió3; esperas individuales y códigos de salida fueron0. El predicado del ensayo produjo un falso fallo. Hubo apagado nativo certificado sólo para el estado de energía; la carga prolongada no se ejecutó. Se conservó y corrigió el ensayo.

## run05

Último checkpoint válido:4, fase3, cero fallos, carga caliente completada y48 archivos correctos. Durante la terminación, el lector vivo hizo una aserción al resolver una dirección física fuera de32MiB. El uso de tablas de un proceso en terminación es la explicación probable; no se guardó el PTE preciso. La fuente de lanzamiento está en `driver-source.py`; las líneas mostradas por el traceback podían corresponder al archivo editado posteriormente y no deben interpretarse sin esa copia.

El controlador cerró el emulador por WM_CLOSE antes de certificar el apagado de Windows. BPB25 quedó sucio. Se conservó el resultado INCOMPLETE y el CAS `v67-reference-cold-warm-controller-exit-poll-failure`. Se corrigió la lectura transitoria y se adelantó la comprobación del estado nativo de apagado.

## run06

Tiempo límite de3600s, cero checkpoints del consumidor. Nueva evidencia: el directorio de WIN32K pasó de1650448 a1769472 bytes durante la verificación de Autochk. Prefijo original exacto,119024 ceros añadidos. La referencia conservaba27 clústeres frente a26 necesarios. No se identificó una instrucción escritora ni se probó una regresión del emulador.

Se preservó el CAS `v67-native-confirmation-win32k-length-recurrence`. Reparación posterior de12 bytes en WORK, con journal, exclusividad de acceso, comprobación de ambas FAT y hashes de los demás archivos. La referencia histórica no se modificó.

## Recuperación run07 y seguimiento

Run07 terminó con dos checkpoints sin errores, apagado nativo y volumen limpio. Su descriptor derivado se publicó después de verificar el resultado guardado; no se relanzó para responder a los avisos de instrucciones. Entre el final guardado de run07 y la comprobación del8 de diciembre no constan otros ensayos de rendimiento: no atribuir trabajo continuo no observado a ese intervalo.

Último checkpoint de investigación posterior: run08, tres recibos fríos de ambas API, cero fallos. El estado corriente está en `CURRENT-STATE.md`; comprobar el resultado y la identidad de cualquier proceso antes de recuperar o iniciar otro ensayo. Los avisos de instrucciones globales y de continuidad se leyeron sin detener ni duplicar experimentos.

Durante run08, una inspección pasiva auxiliar falló al leer el reloj compartido porque su PTE no estaba presente. No pausó la VM, no escribió memoria y no afecta a los recibos coherentes. El observador se corrigió para registrar ese campo opcional como no residente y conservar los demás datos; no se repitió el experimento por ese fallo del diagnóstico. Run08 alcanzó después cinco checkpoints funcionales sin errores.

Run08 terminó posteriormente con los seis checkpoints sin errores, reinicio y apagado nativos y volumen limpio. El ensayo finito no admite ganancia de las dos API por el criterio A/A; se preserva el resultado negativo. No confundir el fallo opcional del observador con un fallo de la carga ni mantener run08 como activo.


## run09 — precondición del medidor CRYPT32

Se recuperó el resultado final guardado: seis checkpoints, un fallo por cada proceso, reinicio y apagado nativos, FAT/BPB limpios. No constan tiempos: la matriz se omitió al fallar la condición de hijo alineado, privado y escribible en0x44 bytes. No se registró VirtualQuery, por lo que no se atribuye una causa específica ni una regresión. Las filas de certificados, almacenes, concurrencia, vida del padre/hijo, reparación y depuración no registran errores. Fuentes exactas guardadas en run09/source-bound; resultado negativo preservado. Siguiente línea independiente: remainder-api. No hubo nuevo experimento entre el resultado guardado y esta reactivación del9 de diciembre.


Run10: una inspección auxiliar se rechazó antes de ejecutar Python porque se eligió un nombre de log ya abierto por el observador principal. No se ejecutó el lector auxiliar, no se pausó/escribió la VM y no se repitió durante la medición. Se conservó la salida del comando. El consumidor fue detectado y quiet=true; las lecturas iniciales de ready no residente se registran como transitorias. Esperar checkpoint coherente, sin inferir fallo del SO.


## run10 — salida del consumidor antes de publicar

INCOMPLETE, cero checkpoints y cero tiempos,1100,84s anfitrión. Detector de ExitTime activado y cierre diagnóstico propio confirmado; no apagado nativo. Código de salida no registrado, causa desconocida; no atribuir automáticamente a espera, RF, parche, kernel ni almacenamiento. DrWatson LOG y USER.DMP idénticos a la referencia derivada, resultados históricos. Se preserva CAS y fuentes. Nuevo ensayo sólo con observabilidad durable y reducción al original para distinguir las hipótesis. Continuar otra línea independiente.


## Cierre run11 y diagnóstico independiente run12

Run11 completó seis checkpoints sin errores, reinicio/apagado nativos, animación y almacenamiento/persistencia correctos. La decisión finita rechaza admisión por A/A caliente y falta de intersección fría/caliente; no repetir para favorecer tiempos. CAS5342f141... verificado antes de reutilizar WORK. Se inició únicamente run12 original-only, con journal durable y DR de una captura para diagnosticar la salida desconocida de run10. Sin prueba de regresión causal de RF/reloj/emulador.


## Cierre run12

Diagnóstico original PASS,37 casos completados, espera e hilo0, dos testigos correctos en caso7, journal79 registros válido y apagado nativo con volumen limpio. No prueba causal de RF ni admisión de alternativas. CASa37a1810... verificado. Sólo después del cierre se adaptó el selector de silencio para la calibración de run13, sin cambiar el predeterminado ni los contratos.


## Run13 terminado y run14 detenido en firmware

Run13 pasó la estabilidad prolongada y calibración, con cierre nativo y persistencia; CAS03228fff... verificado. Al reactivar el10 de diciembre se recuperó ese resultado, sin otras pruebas no observadas en el intervalo. Run14 DX2 llegó al BIOS, no al kernel: checksum/defaults/F1 pese a los cuatro controles estáticos válidos. Se preservaron captura y texto; cierre normal propio (WM_CLOSE, sin fuerza, sin tecla) para guardar y comparar NVR. INCOMPLETE del controlador es consecuencia esperada de ese cierre diagnóstico. Sólo variaron segundos/minutos de NVR; los cuatro checksums siguen válidos. No repetir esa hipótesis ni afirmar incompatibilidad50ms. Guardar CAS negativo antes de reutilizar WORK.


Run14 quedó archivado y su RAW no cambió respecto al previo. No se envió F1 ni se forzó terminación. Se conserva como impedimento de firmware con cuatro checksums estáticos válidos, sin juicio sobre el kernel o50ms. La siguiente línea independiente es run15: observación de prefetch en el386 exacto con calibración corta; no reintento de candidatos rechazados por ruido.


## 2026-12-10 05:22 UTC — preparación del control de waitstates

El restaurado/activación terminó; la configuración se detuvo antes de modificar el archivo o lanzar una VM porque ConfigParser rechazó las claves globales sin sección que admite86Box. Se conservó `waitstate-control/preparation-parser-failure.txt` y se corrigió sólo la lectura añadiendo una sección sintética en memoria. Se continúa desde el disco ya activado, sin repetir restaurado, pruebas aceptadas ni operaciones restringidas. Último checkpoint experimental válido: run15, apagado/volumen aprobados y CAS0ae28a5f81941a81ef4801f6bb9b9e9dfa760d2e706f9b3c54c0a26f575acf69 verificado.


## 2026-12-10 05:56 UTC — composición SMT inconclusa conservada

El primer query de conmutación div10 devolvió UNKNOWN (timeout configurado15000ms; reason_unknown no retenido). Artefactos y fuente conservados en `remainder-composition`, sin tratarlo como UNSAT. r2 separa los lemas aritméticos ya certificados de la conmutación estructural;27 consultas decididas,21 cortes de reanudación transparente. Es una prueba condicional del modelo, no una reparación real de fallos. La VM17 siguió activa, sin reinicio adicional ni duplicación; últimos checkpoints `[2,4]` sin fallos.


## 2026-12-10 06:14 UTC — run17: pérdida de metadatos VGA, no fallo funcional

Escaneo host inicial: WinError299 ReadProcessMemory parcial; sin video metadata. Certificador final: IndexError antes de obtener sus tres muestras/VRAM/bugcheck. Se conservó `INCOMPLETE`; cierre diagnóstico normal tras una observación HAL HLT/IF0, volumen limpio y6006 fresco.114 casos/236 registros/ambos candidatos pasan; nada de esto fabrica el certificado nativo faltante. CAS17 c19191536483736520cf319fc7b5daebdf0234136ef7279e4121066df36c91b0 verificado. Observador nuevo coherente y preflight obligatorio; run18 confirma sólo estado nativo/persistencia sobre ese mismo volumen. MarcadorV003 colisionó en preflight antes de modificar startup; r2 P183 ausente y payload anterior conservado. No se restauró ni duplicó un RAW, ni se repitieron casos aceptados.


## 2026-12-10 06:34 UTC — run18: colisión del nombre del recibo, error del instrumental

El recibo nuevo coincidía con video-*.json; watcher y certificador tomaron ese JSON sin device y fallaron. Se conserva INCOMPLETE, dos checkpoints0errores, volumen limpio y CAS15aa23250ce518c206553db7bb12c4cca45426fe7bb6cf5b396f25d9adf77a1d. Se corrigió el prefijo, se probó el selector con metadatos reales, se añadió guarda de namespace y primer frame del watcher. Run19 usa el mismo volumen y sólo confirmación original breve, sin repetir114casos ni restaurar RAW. Resultados17/18 no reescritos.


## 2026-12-10 07:05 UTC — run19 cerrado; revisión de un requisito añadido por el analizador

El certificador histórico aprobó sus tres muestras/VRAM/bugcheck/FAT; no exige6006 (Event6006_required=false). El analizador adicional lo exigía y rechazó inicialmente. Se preservó esa versión y análisis en run19, se revisó contra el contrato original y se corrigió sin cambiar el certificador ni repetir VM. Todos los demás controles y persistencia pasan.6006 nuevo ausente queda explícito. CAS19 20d1a138fa548ea1ca09c50bc310a1cddd0f88ae9497cbb33b115bce6eef6098; resultados17/18 siguen INCOMPLETE.


## 2026-12-10 — recuperación del resultado instalado sin repetir pruebas

Tras recuperar el contexto, se leyó el resultado ya persistido de la prueba SMT del MSVCRT instalado; no se relanzó. La campaña20 ya había terminado y la mención activa en CURRENT-STATE estaba atrasada: se corrigió con sus resultados/certificados reales y archivo CAS. Run21 se ejecutó después como nueva prueba de otra imagen exacta (MSVCRT instalado0a94), no como repetición para revocar el rechazo del CRT privado08. Pasó sus tres checkpoints y apagado nativo, con6006 opcional ausente preservado. Último checkpoint funcional válido: CAS394ba677d7c47288dcc2e038cf86c43db8790ad9913dd8ceb425e3bb636add05. Siguiente matriz22 preparada con política fijada; ninguna mejora temporal afirmada todavía.


## 2026-12-10 — reinicios del anfitrión durante run22

Último latido09:07:56UTC; cierres/inicios del anfitrión09:10/09:14 y reinicio planificado por TrustedInstaller09:17, confirmados en eventos System. La causa del primer cierre no se deduce del segundo. VM22412 ausente, SYNCHRONIZE falla87 y WORK admite apertura exclusiva de sólo lectura. Sin result.json/certificado final; no se relanzó ni se fabricó cierre. Frío72filas conservadas; caliente70recibos válidos pero QPC por fila perdidos al desaparecer RAM. Matriz caliente y apagado final inconclusos. CAS parcial conservado; PASS21 permanece independiente. Consulta de eventos sin escalación falló por sandbox y dejó captura vacía: se conserva y se usa host-reboot-events-qualified.json obtenida con lectura autorizada fuera del sandbox. No fue un rechazo del revisor automático. Último checkpoint completo funcional: run21 CAS394ba677d7c47288dcc2e038cf86c43db8790ad9913dd8ceb425e3bb636add05. El usuario amplió cinco horas, horizonte16:36:52UTC; continuar cola viable sin duplicar ni repetir operaciones restringidas.


## 2026-12-12 · Recuperación v67

Último checkpoint verificado 20261210-114618-host-reboot-recovery.json. Run22 sigue incompleto. La siguiente prueba se interrumpió en superopt_ssa_v55 por unsupported sbb al modelar el tamaño del objeto. Se conservan fuente y log. session-30m/allocation_r2.py modela únicamente los 12 bytes verificados y contrasta 2.048 ejecuciones con Unicorn. No consta la causa de la discontinuidad posterior de la sesión del 10. No se relanzaron trabajos antiguos.


Sesión 30m del 12 de diciembre. El primer intento hotpit.py excedió la capacidad del payload antes del lanzamiento. hotpit_r2.py compartió cuatro secuencias. El checkpoint 20261212-session30-hot.json verifica el resultado. No se perdió ninguna ejecución PIT. Otros rechazos del instrumental figuran en compact y clock. Sin relanzar run22.
