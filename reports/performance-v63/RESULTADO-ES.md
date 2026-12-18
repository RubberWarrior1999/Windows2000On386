# Windows 2000 Performance v63 — continuación de v62 r7

Trabajo del 5 de diciembre de 2026. Estado: avance experimental, sin promoción. Se completaron cuatro arranques independientes para medición Ring 3, una ROM de calificación del perfilador y un quinto arranque de Windows para perfilado funcional. Strict, ISO v43 y el checkpoint funcional v62 continúan como referencias. No existe una ISO v63 promovida.

## 1. Medición local Ring 3 de KERNEL32

Imagen activa: KERNEL32.DLL SHA-256 `a910aad800e041dd4f25f5838db57de674b4ef449eac79c1b513fe28a0a50ce6`. Sitio RVA **0x36371**, offset de archivo **0x35971**.

| Forma | Bytes exactos, ocho bytes en ambos casos |
|---|---|
| Original | `83 E6 03 F7 DE 83 E6 03` — AND ESI,3; NEG ESI; AND ESI,3 |
| Alternativa | `F7 DE 81 E6 03 00 00 00` — NEG ESI; AND ESI,imm32 |

El benchmark conserva el contexto completo de 18 bytes desde RVA 0x3636E: `8D3401` + fragmento + `03CE8D34D103F0`. El ADD posterior redefine las seis banderas aritméticas. Z3 verifica los ocho registros completos y las seis banderas al final de ese contexto para todos los valores iniciales; esto no certifica las banderas inmediatamente después de AND, cuyo AF es indefinido.

El EXE probado es `ring3/ring3.exe`, SHA-256 `c74d351ad37f36ebb1148b76ef979e99eef392f8536be35d0306bc059b5768c7`. Tres páginas RX residentes, VirtualLock verificado, dos copias originales A0/A1 y una alternativa B; CS=0x1B, IF=1, TF=DF=0. Cada arranque registra 216 ventanas cronometradas, con tres repeticiones de A0/A1/A1/A0, ABBA y BAAB para seis tamaños. Calentamiento, reserva, protección, preparación, comprobaciones y escritura de informes quedan fuera de QPC. CALL, prólogo, preparación común y retorno quedan dentro de ambas variantes por igual.

Se hicieron dos arranques de prioridad normal y otros dos con el hijo HIGH_PRIORITY_CLASS/THREAD_PRIORITY_HIGHEST; no se mezclan cohortes. El perfil HIGH se registra como clase 0x80/hilo 2 y no cambia las prioridades del resto del sistema. Todos los lotes pasan sus checksums, conservación de código y condiciones de entrada. La comparación de componentes ejecutables de estos cuatro ensayos no detecta diferencias después de preparar los fixtures.

Resultados HIGH, dos arranques, mediana por ejecución del fragmento:

| Ejecuciones por muestra | Diferencia A−B | Equivalente solicitado a 40 MHz | Supera todos los controles declarados |
|---:|---:|---:|---|
| 1.024 | 49,72 ns | 1,99 ciclos | No: presupuesto de observación |
| 4.096 | 50,03 ns | 2,00 ciclos | No: presupuesto de observación |
| 16.384 | 47,37 ns | 1,89 ciclos | No: ruido A/A y signos |
| 65.536 | 69,07 ns | 2,76 ciclos | No: ruido A/A |
| **262.144** | **53,83 ns** | **2,15 ciclos** | **Sí, en ambos arranques y órdenes** |
| 1.048.576 | 47,84 ns | 1,91 ciclos | No: ruido A/A |

262.144 es el menor tamaño **probado** que supera los controles en esta cohorte; equivale a 16.384 iteraciones exteriores con desenrollado 16. No es un mínimo universal ni garantiza que una muestra mayor sea mejor. Los controles incluyen máximo efecto A/A, ocho costes máximos de pareja QPC vacía, ambos órdenes y el control individual de cada arranque. El signo es positivo en las 12 parejas del nivel aprobado. Su probabilidad de signos 0,000244 supone independencia entre parejas; pueden estar correlacionadas dentro de un mismo arranque. Dos arranques no establecen significación poblacional general.

Con prioridad normal ningún tamaño supera los controles. No se descarta por ello la equivalencia local ni el ahorro observado bajo HIGH. Tampoco se convierte este resultado en una aceleración global certificada.

**Alcance de alineación:** las 16 copias de 18 bytes recorren ocho alineaciones impares, incluida la del original; la primera ventana copiada tiene desplazamiento 0x123, frente a 0x371 del sitio original. Es una medida del contexto copiado con esa mezcla de alineaciones, no una certificación del rendimiento en la VA original. Quedan pendientes rotación de código entre direcciones y un piloto con una única dirección estática y alineación exacta. Los ciclos de la tabla son equivalentes de tiempo QPC a la frecuencia configurada, no ciclos exclusivos del hilo.

Datos: `ring3/high-two-boots-r2/result.json`, `ring3/normal-two-boots-r2/result.json`, `ring3/measurement-context.json`. Los resultados iniciales se conservan; r2 añade el veto por controles de cada arranque y la advertencia de correlación.

## 2. QPC, planificación y esperas

QPC declara 1.193.182 Hz: un tick nominal PIT de 838,095 ns. Las parejas vacías HIGH cuestan 40–41 ticks; ese coste de dos llamadas no es la resolución del contador.

El driver de prueba se carga mediante SCM y el cargador NT5 normal en una copia independiente. Exige procesador único, conserva IF, solo enclava/lee PIT canal 0 y no lo reprograma. Para 64 muestras compara deltas de KeQueryPerformanceCounter con dos cotas PIT externas; 64 válidas, cero cruces de recarga y cero violaciones. El host vuelve a comprobar cada muestra. La medición se hace **después** de todos los lotes Ring 3. No traslada costes CPL0/IF=0 a CPL3. Artefactos probados: `PIT-calibration/attempt03`; comprobación: `PIT-calibration/verified.json`.

| Arranque | Prioridad | Suma QPC de las ventanas | CPU del hilo contabilizada |
|---|---|---:|---:|
| 1 | Normal | 266,714 s | 21,278 s |
| 2 | Normal | 142,685 s | 19,524 s |
| 3 | HIGH | 18,851 s | 18,639 s |
| 4 | HIGH | 19,052 s | 18,624 s |

GetThreadTimes tiene cuantización gruesa; estas sumas no identifican directamente intervalos Ready o Waiting. El resultado es compatible con una contribución importante de planificación/interferencia, pero no identifica por sí solo prioridades dinámicas, culpables, fallos de página o latencia de disco. El arranque 4 contiene fixtures PIT adicionales todavía inactivos durante el benchmark: no se presentan como discos iniciales bit a bit idénticos al arranque 3.

Se vincularon al código del núcleo exacto ocho campos: PCR CurrentThread 0xFFDFF124; Cid PID/TID ETHREAD +0x1E0/+0x1E4; prioridad dinámica KTHREAD +0x33; base +0x68; quantum +0x6B; KernelTime/UserTime +0x138/+0x13C. Las prioridades son lecturas con signo. No son los offsets de XP. `kernel-adapter.json` conserva bytes, RVAs y fuentes de cada vínculo. Falta cerrar todas las escrituras de estado, cambios de contexto y generaciones de hilo para obtener una cronología continua de Ready/Running/Waiting. Las muestras aisladas no se convierten en tiempos de residencia.

La discrepancia histórica de 18,017 frente a 1,510 s sigue sin una causa exacta certificada. No se atribuye a SFC ni a un kernel acelerado. Las cuatro series QPC difieren; no se ha demostrado determinismo de recorridos. El RTC no se fijó para esa comparación; el fuente exacto del perfilador tiene sincronización del reloj activada por defecto si falta `time_sync`. Antes de una prueba de determinismo deben fijarse RTC, estado inicial y punto de comparación. Véanse `RTC-source-binding.json` y `ring3/scheduling-diagnostic.json`.

## 3. Perfil dinámico real y contabilidad

Se adaptaron contadores genéricos de NT4 v43, sin importar offsets del núcleo NT4. Revisión probada: `profiler-r2/86Box.exe`, SHA-256 `4192a3a5773afc418c1a004a6539dc73effdd18b7eddade1b6b6d3f8d88ffd1d`. Es un emulador instrumentado separado; nunca se usa para las mediciones Ring 3 anteriores.

La ROM privada sin disco confirma Am386 DX-40 real del modelo, bus 40 MHz y multiplicador 1; dos UD2 producen dos entregas, 500 LOCK XADD producen 500 #UD y ninguna escritura nativa. El control ADD registra 10.000 pasos nativos; XADD inválida no se contabiliza como nativa. Entre los marcadores hay 130.244 ciclos del modelo frente a 130.575,22 equivalentes PIT, dentro de la tolerancia declarada de frontera/contador. Eso califica el instrumental, no el manejador de Windows.

El piloto de Windows arranca de otra copia del mismo CAS funcional. Completa ocho casos de recursos, 32 conversiones reales de descriptor de seguridad y DIB 1/4/8/16/24/32 bpp con blancos/negros, BitBlt y lectura del píxel. Cero fallos. No sustituye las pruebas prolongadas de texto, reflejos, StretchBlt, COW o concurrencia. Se retiene el proceso para congelar coherentemente su generación y sus DLL.

| Sitio original observado | Pasos con bytes coincidentes, desde arranque hasta congelación |
|---|---:|
| KERNEL32 RVA 0x36371 | 8 |
| NTDLL export RVA 0x1608E | 77 |
| NTDLL NEG CX RVA 0x160A0 | 77 |
| HAL RVA 0x14226, INIT | 0 |
| HAL RVA 0x143A6, INIT | 1 |

Los 77 pasos incluyen los 32 del fixture y otras ejecuciones del arranque; no son 77 llamadas exclusivas del fixture. Los ceros tampoco prueban código muerto. Los módulos se contrastan con listas NT5 congeladas y prefijos de fuente cuando están disponibles; los epochs completos de carga/descarga no están cerrados.

Se observaron **1.385.990** pasos por desvíos seleccionados y el mismo número de entradas a sus cuerpos, con correspondencia por los 497 pares. Son las mismas operaciones, **no 2.771.980 llamadas**. Se ejecutaron entradas de 172 auxiliares distintos. Los contadores globales de hits siguen contando aunque se agoten los 16 slots de atribución CR3: hubo 1.616 incidencias entre ambas vistas, por lo que la distribución completa por proceso no está certificada.

Se capturaron **160.159 entregas reales de #UD**, separadas de intentos de opcode y de auxiliares. Sin embargo, hubo 6.557.404 lecturas de opcode no disponibles en el barrido: el total absoluto de todas las entregas no está certificado. Hay módulos no atribuibles y prefijos de instrucción parciales. Los contadores conservan filas, direcciones, CR3, FS, CPL, fases y límites de lectura; cero overflow de filas y cero débitos negativos observados. Ningún intervalo inclusivo de retorno se suma a los débitos exclusivos de dispatch. No hay coste exclusivo completo de auxiliares ni desglose temporal del planificador certificado. Cero filas Ring 3 pendientes al congelar; un flag pending en una fila Ring 0 no demuestra un manejador atascado.

El ledger genérico rechaza solapamientos y muestras presentadas como intervalos completos; resta la unión de intervalos anidados, no la suma de duraciones inclusivas. Pruebas en `test_accounting_perf_v63.py`.

### Prioridades que ya se basan en frecuencias observadas

NTOSKRNL RVA **0x53DCD** acumula 47.184 #UD y 10.540 pasos por su auxiliar seleccionado. El cuerpo de RVA **0x2D7D10** contiene stores de restauración en **0x2D7DFD** y **0x2D7E07**, dirigidos a 0x53DCD y 0x53DD1. El estado final conserva opcode original y flag=1, compatible con esa ruta conservadora. No se registró la secuencia temporal completa de transiciones; no se le atribuye causalidad exclusiva. Esta restauración local de RAM **no demuestra sustitución de NTOSKRNL en disco por WFP**.

KERNEL32 RVA **0xB5DE** y **0xB5CA** acumulan 29.961 y 29.024 #UD, próximos a los exports InterlockedDecrement e InterlockedIncrement. Se prioriza analizar sus llamadores y resultados vivos antes de proponer sustituciones nativas. Cambiar genéricamente XADD por INC/DEC más una lectura posterior puede cambiar el valor devuelto bajo concurrencia: no se integra esa simplificación.

Los 21 contextos XCHG de cuatro bytes y los dos de cinco quedan ordenados por las nuevas frecuencias. Los primeros sitios son 0xAF3E2 (4.255 entradas), 0xC05FC (2.028), 0xAAB4B (725), 0xAB750 (343) y 0xA7E6B (165). Son prioridades de cierre de contratos, no candidatos promovidos. Variantes de un mismo sitio no representan ahorros independientes. Detalle: `profile-workload/priorities.json`, `validation.json` y `all-target-counts.json`.

## 4. Contratos de KERNEL32, NTDLL y HAL

La auditoría examina CFG con raíces, exports, referencias directas y HIGHLOW, y 1.452 archivos de SYSTEM32 para consumidores importados. ADVAPI32.DLL y SAMSRV.DLL importan RtlAbsoluteToSelfRelativeSD. Eso no cierra GetProcAddress, referencias calculadas o consumidores externos.

KERNEL32 conserva entradas antiguas en 0x36374 y 0x36376 que caerían dentro de las codificaciones nuevas; no se demuestra que sean alcanzables, pero tampoco se ha cerrado todo acceso calculado. Quedan observadores asíncronos, reanudación de excepciones y consumidores que interpreten estados intermedios. La política Performance no exige reproducir la traza TF/#DB original; sí mantener operativa la depuración del código nuevo. Se conservan los smoke tests r7, sin presentarlos como pruebas nuevas del benchmark TF=0.

NTDLL conserva las 192 comparaciones y 256 fallos de lectura reparados de v62. El éxito local no se invalida por un impacto global pequeño. Faltan referencias y entradas completas para integración global. HAL continúa con RVAs 0x14226 y 0x143A6, 13→9 y 12→10 bytes potenciales; su sección INIT es descartable y no se ofrece a auxiliares permanentes. No se cerró un nuevo contrato global ni se instaló ninguna de estas alternativas en los DLL activos.

## 5. Síntesis, lemas y corpus persistente

Se demuestran 24 lemas de valores en anchuras 8/16/32: máscaras AND consecutivas, negación con máscara baja, cancelaciones XOR y aritméticas, doble negación y factores LEA 3/5/9. La ley de negación usa la condición modular **m & (m+1) = 0**; sin ella Z3 produce tres contraejemplos permanentes, uno por anchura. No se generaliza a máscaras arbitrarias ni a flags/memoria.

La caché persistente canonicaliza DAG de expresiones y conserva 498 hits de prefiltrado, 257 misses y siete consultas de contexto; no elimina la comprobación final de todos los observables. En este pequeño barrido no se aplicó la reescritura de máscara al DAG (cero rewrites). Se probaron cuatro ventanas por KERNEL32, NTDLL y HAL; se redescubre la ventana KERNEL32 ya conocida de v62, no un candidato nuevo certificado. El recibo inicial tiene un campo ambiguo sobre deduplicación; `profile-workload/validation.json` corrige expresamente su alcance: no se calculó una unión de descubrimientos únicos.

El corpus se bifurca desde su checkpoint v62, sin alterar esa base. Un presupuesto adicional de 182,73 s deja **58 DONE, 116 DEFERRED y 19.843 PENDING**, sin trabajos RUNNING. Los máximos retenidos pasan de 13.638/430/43/235 a **13.836 divisiones, 431 descubrimientos DIV, 44 permutaciones y 236 hallazgos SSA**. Incluyen datos heredados y parciales; no son una unión única ni integraciones. Se conservan presupuestos adaptativos, leases del host y recibos, sin dejar búsquedas de fondo compitiendo con Windows.

## 6. Beneficio acumulativo e integración

Separación mantenida: prueba matemática local, tiempo local copiado, frecuencia observada, proyección y rendimiento global. Ocho ejecuciones y 53,83 ns darían una proyección puramente condicional de aproximadamente **0,43 μs** en este piloto; trasladar el ahorro a la dirección real y a otras cargas requiere sus contratos y mediciones. No es un ahorro acumulado certificado. No se extrapolan contadores DXT ni se usa la ausencia de mejora global como rechazo algebraico.

No existe todavía un conjunto nuevo de candidatos de contrato completamente cerrado para comparar dos imágenes completas. No hay combinaciones integradas, mejora global medida ni promoción v63. Se mantienen los tests individuales para atribuir regresiones cuando se alcance ese conjunto.

## 7. Espacio y auxiliares

El ledger conserva por separado los 20 bytes potenciales del inventario v62 y los 24 heredados de DIV10/restauraciones; no se suman como una unión independiente de ventanas. El fragmento KERNEL32 de ocho bytes no libera bytes. Las formas compactas requieren cerrar redistribución, entradas, saltos, relocaciones, tablas y observadores.

**Nuevo espacio certificado: 0; asignado: 0; reutilizado: 0.** No se eliminan trampolines ni auxiliares completos sobre espacio potencial. INIT de HAL queda excluido de consumidores permanentes. Continúan los contratos de memoria/faults de XCHG, DIV10 y restauraciones de flags; el orden dinámico anterior permite priorizarlos.

## 8. Persistencia, estabilidad y compatibilidad

Se comprueban 4.844 archivos ejecutables antes del piloto de perfilado y 4.845 después. Las diferencias son únicamente el probe Startup instalado y el recurso PE generado. Se verifica el SHA del probe y el payload final de V63_NAME, tipo 10, idioma 0x409, 50 bytes. **Cero diferencias inesperadas de componentes**. Eso acredita esta observación en disco, no persistencia con SFC activo y reinicios limpios.

La atestación presente recupera los 497 cuerpos auxiliares, sin diferencias ni coincidencias v19. Al añadir lectura NT5 de PAGEFILE y PFN con cadena inversa comprobada se recuperan **489 sitios seleccionados, uno con opcode original/flag=1 y siete no disponibles con PTE=0**. Los siete son RVAs 0x14B1F4, 0x14BAAE, 0x14C330, 0x14C411, 0x14C422, 0x14C433 y 0x1564A7. No se fabrican sus bytes ni se afirma haber ejecutado todos los auxiliares. La asociación PFN del directorio 0x30000 se rechaza cuando no satisface propiedad; para la lectura ampliada se identifica expresamente otro CR3 de proceso con propiedad validada.

VGA no aparecía en RAM presente. Su stub exacto se encuentra en PAGEFILE offset **0xFFFF00** (decimal 16.776.960); los PTE de índice 0 lo vinculan a una VA y las lecturas pasan por OwnedMemory NT5. Se comprueban **[1,1,3,1]**, los trece saltos y flags=1. La IAT apunta a **0xA00B24EB**, export exacto EngQuerySystemAttribute de WIN32K, y sus doce bytes iniciales coinciden. El lector rechaza PFN de transición no demostrados. Pruebas: `paged-VGA-perf-v63-profile-b1.json`, `profile-workload/validation.json` y las atestaciones del runtime.

SFC nativo conserva 48 bloques de código disponibles coincidentes, cero diferencias y 140 no disponibles; la IAT se excluye explícitamente, sin certificarla por ocultación. El guard de primera entrada 0xD0D4=1 y el estado 0x10A50=0. **No está acreditada su inicialización completa**, no se identificó al escritor histórico v19 y no se hicieron apagados limpios/reinicios de persistencia bajo esa condición. No se desactiva SFC globalmente. Las cinco VM de esta revisión se congelan y cierran por el harness, no se presentan como apagados limpios.

Las pruebas prolongadas heredadas se conservan; este piloto no recertifica concurrencia/COW/estabilidad prolongada. El diagnóstico 486 de IDE/IRQ/ATAPI y STOP 0x7B, y CMOS SP3G, siguen pendientes de una nueva sesión dedicada. No se cambia VGA para intentar resolver un fallo previo a su carga.

## 9. RAS y atomics

No se modifica el planificador, las rutas de excepción ni el manejador general CMPXCHG8B. RAS 32 con escritura final única y forward-roll 64 continúan como investigaciones separadas, sin integración nueva. Se retienen los contraejemplos de publicación en dos stores y los contratos de COW/permisos/residencia. Las frecuencias Interlocked nuevas permiten priorizar sustituciones nativas antes de recurrir a RAS.

## 10. Verificación, recuperación y siguiente checkpoint

Pasan 20 regresiones de Ring 3, caché/flags, PIT y contabilidad, más una regresión permanente de serialización SMT: **21 tests**. Se reproducen **29 consultas SMT únicas**, incluidas SAT y UNSAT, con SHA-256 exactos. La comprobación detectó CRLF en los 27 ficheros de lemas: se conserva `lemmas/serialization-before.zip`, se normalizan únicamente finales de línea a los bytes declarados y se vuelven a ejecutar las consultas. El generador se corrige a escritura binaria. No se oculta el fallo de instrumental ni se usa un hash discrepante como certificado.

También se conserva el intento inicial del driver y la revisión inicial no calificada del perfilador. El fixture de IDs escribió cadenas decimales en un campo hexadecimal: son etiquetas opacas; el analizador verifica su valor leído, PC y bytes para los 1.496 destinos. Los contadores no se indexan mediante esas etiquetas. Las limitaciones quedan en `profile-workload/validation.json`.

`verification.json` comprueba hashes completos de ISO, checkpoint, paquetes v62/r7, 29 assets cfg/NVR y recibos heredados, además de los binarios activos. El disco elegido sigue protegido contra escritura. La recuperación y las retiradas se rigen por **RECUPERACION-ES.md** y `storage-final.json`. Se retiraron los cinco RAW temporales con recibos de finalización, después de verificar CAS completo y hash del RAW mediante handle exclusivo: se liberaron **3.798.208.512 bytes asignados, aproximadamente 3,54 GiB**. Queda un solo `disk.img`, el checkpoint elegido. Los cinco CAS conservan cada estado final completo y sus dependencias verificadas.

Siguiente orden de trabajo: cerrar atribución por proceso y ventanas temporales del perfilador; seguir las rutas conservadoras del XADD 0x53DCD y los dos Interlocked frecuentes; abordar los XCHG ordenados por frecuencia; repetir el microbenchmark con direcciones rotadas/alineación exacta; completar scheduler NT5 continuo y SFC inicializado con reinicios limpios; retomar 486/CMOS con medios independientes. Se conserva el progreso del corpus para reanudar sin repetir trabajos ni transferir certificados entre binarios.
