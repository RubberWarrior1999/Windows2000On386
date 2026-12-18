# Windows 2000 Performance v60

Estado: investigación independiente de v59. Ninguna promoción de binarios, RAS, ISO o Strict. Los resultados experimentales cerrados y los contratos pendientes se detallan por separado. `continuation-result.json` vincula los ensayos finales y los hashes protegidos cuando se completa su cierre.

La ampliación [forward-roll y LEA](FORWARD-ROLL-ES.md) conserva nuevos contraejemplos de publicación partida y reducción por igualdad de registros, compara los precedentes NetBSD/ARM y demuestra dieciséis plantillas aritméticas LEA. Continúa siendo una línea conceptual, sin nueva integración ni coste PIT de RAS.

## Persistencia de NTOSKRNL y demás componentes

Se prepararon dos copias nuevas desde el checkpoint funcional Am386, con programa de prueba v59 idéntico y sin conectar la ISO. La primera conserva SFC nativo y sustituye solo el miembro NTOSKRNL de SP4.CAB por el kernel instalado. La segunda conserva el CAB antiguo y SFC nativo e instala la NTDLL instrumental previamente probada, para ampliar la observación de operaciones de archivo a otros procesos. Sus pruebas son diagnósticas concurrentes, no una comparación A/B de rendimiento.

Antes y después se enumeran todos los archivos asignados con extensiones EXE, DLL, SYS, DRV, OCX, CPL, SCR, TSP, AX y ACM en los árboles del disco; cada contenido tiene SHA-256. La enumeración no se limita a NTOSKRNL. No equivale a inventariar miembros comprimidos o fuentes no asignadas: esas fuentes conservan su inventario independiente v59. Las ubicaciones y planes están en `native-aligned-location.json`, `ntdll-trace-location.json` y sus casos de almacenamiento v59 prefijados `v60-`.

El trazador NTDLL conserva los números de syscall y los resultados nativos en seis entradas Nt/Zw. Sigue siendo instrumental: cambia tamaño y tiempos, registra solo ciertas respuestas de apertura, puede perder rutas con handles no conocidos o syscalls directas, y necesita resolver nombres relativos y reutilización de handles. Una ausencia de escrituras no descarta al proceso. No se desactivó SFC globalmente.

Los dos ensayos cerraron con Explorer y sin STOP: 1.470 y 1.140 unidades de presupuesto del harness. La duración anfitriona registrada fue 1.975,69 y 1.570,93 segundos, respectivamente. Se conservaron los hashes de los **4.844 archivos de componentes por extensión**. El inventario bruto inicial incluía también PAGEFILE.SYS por su extensión SYS; se conservó ese recibo y se excluyó explícitamente el archivo de paginación del resultado de persistencia de componentes. Solo PAGEFILE cambió. No se presume que cada archivo por extensión sea código ejecutable demostrado.

Ambas capturas RAM coinciden en los 497 cuerpos auxiliares recientes; los sitios seleccionados visibles son 370 y 412, respectivamente, con el resto clasificado sin inventar páginas. La sonda pasó texto y comenzó la carga concurrente, pero no produjo los marcadores finales de carga ni aplicaciones dentro del presupuesto. Es un ensayo funcional incompleto, no PASS ni un error funcional demostrado. La inspección estructural final del proceso de prueba encontró un hilo con byte de estado 5 y pila disponible; sus palabras son candidatos de retorno, no un desenrollado certificado ni una atribución de la espera.

La lectura con propiedad PFN comprobada recuperó **SFC+10A50=0 en ambos finales**, con SFCDisable cero. La variante alineada no superó, por tanto, la obligación de SFC completamente inicializado. El trazador NTDLL tuvo cero registros NTOSKRNL en los catorce procesos de usuario legibles; el proceso System fue rechazado por no satisfacer la relación de propiedad del directorio exigida para procesos de usuario, sin relajar el lector. Estos ceros no identifican ni descartan al escritor. El caso de restauración original continúa protegido y la causa exacta sigue pendiente.

Los ensayos actuales terminan en capturas detenidas del emulador. **No certifican apagados limpios ni varios reinicios limpios.** Esas obligaciones siguen abiertas y no se sustituyen por las tres observaciones de encendido de v59. La aceptación de un CAB alineado por WFP requiere además inicialización completa de SFC y persistencia después de la carga. El global SFC+10A50 es un indicio de inicialización completada de esta versión, no una prueba universal de que cada watcher esté progresando.

## Propiedad de páginas de transición

`owned_transition_v60.py` añade un lector específico del kernel `edab541d…`. La secuencia exacta de MmUnlockPages en RVA 371DB identifica la base PFN mediante el global RVA 81AB0 y su paso de 24 bytes. Se comparan bytes reubicados del accesor en RAM antes de usarlo.

Para cada página no presente de transición, se exige que la entrada PFN apunte a la dirección virtual de su PTE y al frame de la tabla de páginas. La entrada PFN de esa tabla debe apuntar a su PDE y al CR3 del proceso. En lectores de usuario se comprueba también el enlace del PFN del directorio con el EPROCESS y su DirectoryTableBase. Todas las lecturas están acotadas a RAM capturada; los prototipos, alias sin relación inversa demostrada y layouts de otros kernels se rechazan.

En la captura larga de SFC v59 se recuperaron los cuatro registros previos con esa cadena inversa sin errores, y se conservó un segundo resultado `owned-perf-v59-am386-sfc-trace-long-owner-v2.json`. La lectura de v59 original permanece intacta. Los cuatro registros son dos aperturas y dos cierres desde Winlogon; no atribuyen todavía una escritura de reemplazo. Los seis tests de propiedad rechazan enlaces PTE, PDE, frame y CR3 incorrectos y páginas de prototipo. Junto a retención y lectores anteriores pasan 22 tests.

## Diferencia de rendimiento del Am386

`performance-comparability.json` compara los artefactos históricos. Las configuraciones finales difieren únicamente en UUID, pero el disco inicial y el arranque no eran iguales: el ensayo largo instrumental partió de una captura posterior, con SFC modificado y distinto historial de paginación. El programa de carga sí tiene el mismo hash `108d2470…`.

El cociente entre 8.527 y 135 rondas es 63,16; entre los contadores de trabajadores 26.041 y 984 es 26,46. Esos contadores son iteraciones que incluyen comprobación, operación Interlocked y Sleep, no número de fallos COW ni todas las operaciones atómicas. Los tiempos invitados finales incluyen la espera de salida de trabajadores. No se ha identificado una aceleración del kernel ni un cuello de botella causal.

Queda especificado el control serial A/A y A/B/A desde discos y NVR idénticos, manteniendo una única variable, con deltas por fase de CPU de Winlogon/SFC, tiempos de hilo y espera, paginación, solicitudes y bytes de disco, reloj invitado y reloj monotónico anfitrión. Las dos pruebas diagnósticas actuales comparten recursos y no satisfacen ese control. No se presentan como A/B ni como medida de mejora del sistema.

## Auxiliares XCHG y restauración de flags

Se mantienen los 21 candidatos condicionales de cuatro bytes y los dos de cinco bytes de v59. El ahorro PIT anterior corresponde a fragmentos residentes, no a todo el auxiliar con permisos, COW, fallo y recuperación. La ruta CLI/MOV y el XCHG de memoria tienen contratos diferentes ante actores externos y excepciones; el ahorro aislado no cierra esos contratos.

`flags/result.json` refina dos ventanas de once bytes, asociadas a sitios 12ECA3 y DE000. El cálculo de retorno mediante la máscara aritmética 8D5h coincide para TF/DF arbitrarios en el modelo. Eso no demuestra TF=DF=0 en todas las entradas. Se conservan contraejemplos para flags intermedios completos y contenido residual de pila. Faltan alias y observadores de pila, fallos, caminos asíncronos y funcionamiento de depuración del código transformado. Las dos ventanas conservan once bytes potenciales cada una y cero certificados.

## Catálogo PIT y atomicidad en modo usuario

Se generaron seis pares nuevos para cinco perfiles: Am386 DX-40, DX2, DX4 y Am5x86 133/160. Se comprueban resultados según el contrato: CF se excluye únicamente donde se declara muerto, y los flags aritméticos se excluyen para OR/BTS donde todos están muertos. Los demás registros, flags y extremos se comparan; las diferencias admitidas no se ocultan bajo una igualdad completa.

La ROM ejecuta en Ring 0 con IF=0 y memoria residente ordinaria. Se conserva el control de reloj y el frente de ciclos/bytes por CPU. El perfil 160 sigue siendo experimental del modelo, sin acreditación física. Las medidas y sus límites están en `native-PIT/results.json` cuando termina la recolección. No incluyen el coste completo #UD, RAS, auxiliares Ring 3 ni sobrecarga del planificador; esas categorías permanecen sin medida nueva.

La recolección terminó con 30 pares, 25 frentes y calibración relativa 133/160 dentro de la tolerancia del instrumental. En Am386: contexto CLI/MOV → XCHG, 9,001 ciclos y 3 bytes ahorrados; contexto de cuatro bytes, 2,003 ciclos y 2 bytes; ADD → INC y SUB → DEC con CF muerto, 3,000 ciclos cada uno sin ahorro de bytes; OR → BTS con flags muertos, 1,006 ciclos con **un byte adicional**. El control idéntico dio delta cero. Son deltas pareados de fragmentos con preparación y captura comunes, con 16 muestras por par; no se trasladan a Windows ni a auxiliares completos. El coste adicional de BTS muestra por qué deben mantenerse ambos ejes de Pareto.

El estudio adicional de [instrucciones nativas y RAS](RAS-ES.md) contiene 18 consultas modulares, exploración acotada de intercalaciones y contraejemplos permanentes. Se preserva además un caso ABA que rechaza perder la versión alta de un CAS de 64 bits. No se ha instalado RAS ni eliminado el manejador general.

## DIV10, compactación y espacio

Se mantiene la prueba local de DIV10 ligada al KERNEL32 `a910aad8…`, incluida la guarda y dirección de su tabla de nueve saltos. Entradas indirectas externas, referencias compartidas, observadores de código y recuperación con direcciones trasladadas siguen abiertas. La ampliación de aritmética y RAS no las cierra automáticamente.

El registro de espacio conserva 2 bytes potenciales de DIV10 y 22 de las restauraciones previas a CMP. **Potenciales: 24; certificados: 0; asignados: 0; efectivamente reutilizados: 0.** No se escribe una implementación inline ni se elimina un auxiliar sin un productor de espacio certificado y un consumidor con contrato compatible.

## Placas 486

La evidencia v59 de 4DPS demuestra controladoras y puertos IDE registrados, geometría y estado de taskfile, pero no entrega efectiva de IRQ14/15 ni éxito de enumeración ATAPI. La ausencia de objetos Disk sigue siendo una observación, no una causa exacta. La tabla compilada de callbacks no acredita por sí sola todos los offsets del instrumental. No hay un nuevo arranque 486 certificado en esta continuación.

Queda pendiente cerrar la cadena orden ATA → irqstat del dispositivo → nivel del PIC → máscara/IRR/ISR → entrada de ISR de Windows → solicitud ATAPI completada → creación de objetos Disk, mediante una captura temporal y no solo un estado final. La SP3G necesita entrada BIOS por mecanismo de teclado que reproduzca el controlador y su IRQ, aceptación de CMOS y disco configurado; los intentos de anillo BIOS v59 no bastan. VGA no se modifica para esos fallos anteriores a su inicialización.

## Corpus SSA y persistencia de descubrimientos

La cola v60 se bifurcó con backup SQLite de v59 sin modificarla. Una tanda de 182,86 segundos terminó con 44 DONE, 98 DEFERRED y 19.875 PENDING. La prioridad sigue siendo estática; no se inventó frecuencia dinámica.

`corpus_retention_v60.py` conserva recibos identificados por hash del resultado completo antes de comenzar SSA y después de cada resultado SSA válido. Un timeout posterior queda como disposición actual, sin borrar el recibo. Los contadores persistentes usan el máximo por trabajo y contrato, sin sumar de nuevo cada intento: 13.276 divisiones, 417 descubrimientos DIV, 43 permutaciones y 165 SSA en la tanda cerrada, incluyendo herencia y resultados parciales. No son una unión única de candidatos ni pruebas nuevas de integración. La validación de fuente, contrato, caché y cada candidato sigue siendo obligatoria. Cuatro regresiones comprueban que los timeouts no borran, no se duplican reintentos y se mantienen los recibos.

## Reproducción y conservación

Ejecutar desde la raíz del proyecto. Cada creador rechaza destinos existentes; versionar rutas para nuevas repeticiones. `run_persistence_v60.py` prepara solo las dos copias explícitas. `decode_owned_trace_v60.py` exige una captura detenida coherente y PAGEFILE del mismo caso. `corpus_resume_v60.py --seconds 180` continúa su cola independiente; no repetir `--prepare`. `perf_native_ring0_pit_v60.py` crea y mide ROM privadas; ninguna tabla de ciclos sustituye certificados de memoria o Windows.

El almacenamiento CAS permanece en v59 para respetar sus guardas de ruta; los casos y recibos v60 se identifican con su prefijo. No se retiran discos de estas pruebas ni la copia protegida del fallo. `close_perf_v60.py` verifica de nuevo los hashes completos de ISO v43, checkpoint v58 y copia Am386 v59 al cerrar las observaciones. Las instrucciones históricas de regeneración de ISO continúan vigentes y no se ejecutan para promover esta investigación.
