# Windows 2000 v59 — continuación sobre la referencia v43

Estado: investigación experimental; ninguna promoción a la ISO ni a Strict. La prueba Am386 terminó con Explorer y las sondas funcionales en PASS, pero se detectó un **fallo de persistencia de NTOSKRNL**. La copia queda protegida mientras se identifica al responsable. Las pruebas funcionales, la identidad del kernel ejecutado y la persistencia en disco se evalúan por separado.

## Prioridad: restauración de NTOSKRNL v19

El kernel inicial del checkpoint era `edab541dd609761620ae407d0275887203c9ea0a12f02e410ea77e6799dfa48e`. Al finalizar, el disco contenía `b4be2f47568ae153e26ccdea08fe2c12996757f3c9ed1879394894f4b3c13a9d`: coincidencia exacta con `installer-v19/ntoskrnl.exe` y con el NTOSKRNL extraído de `WINNT.1/Driver Cache/i386/SP4.CAB`. La igualdad identifica una fuente candidata; por sí sola no identifica al proceso que escribió el archivo.

La captura detenida de RAM sí conserva los **497 cuerpos auxiliares completos** de la referencia reciente, después de aplicar sus reubicaciones a `0x80400000`: 497 coincidencias, ninguna diferencia y ninguna coincidencia con v19 en esos RVA. De los sitios originales, 339 muestran el desvío seleccionado, dos mantienen los bytes de referencia y 156 no están disponibles en páginas presentes. No se atribuye a toda la imagen mutable en RAM el hash de un archivo. Evidencia: `windows/am386-combined-resume/RUNNING-KERNEL-SITES.json`.

`PINNED-PERSISTENCE.json` conserva la copia Am386 final, SHA-256 `62dafbd11bb16542c6d589bf570399fcd910b24121d9bb93a30aea63e7c8ca8f`; la limpieza la omite expresamente. El checkpoint v58, Strict y la ISO v43 se mantienen intactos.

El inventario de los dos discos confirma SFC original, `SFCDisable=0`, ausencia de NTOSKRNL en DLLCACHE y SP4.CAB antiguo en WINNT.1. Se enumeraron también WINNT.0, todos los CAB asignados y las rutas de instalación del registro. Algunas ramas de las colmenas capturadas sin apagado limpio no pudieron leerse: se registran como incompletas, sin asumir que no contienen referencias. La ISO v43 se leyó sin montarla ni conectarla al invitado: sus NTOSKRNL comprimido y dentro de SP4.CAB son `9ed5a4527806344f1d878a5beec7a9deef1262bdc213fcc2e0a1929b4ccab7aa`, no v19. Los hashes completos constan en `persistence/source-inventory/inventory.json` y `persistence/iso-inventory/inventory.json`.

Los eventos preservados no identifican todavía al escritor. Se preparó un trazador privado de 45 sitios de llamada SFC, con política nativa sin cambios, registro de PID/TID, estado de retorno, argumentos y nombres NTOSKRNL. Superó 270 pruebas de ABI/reubicación con API simulada. La primera compilación falló una regresión del marcador; nunca se ejecutó en Windows. La revisión r2 se ejecutó exclusivamente en copias independientes. El primer intento no pudo crear el escritorio privado del sandbox y no ejecutó Windows; el reintento oculto sí arrancó. Un fallo del instrumental no se clasifica como fallo de Windows.

### Trazado y límites de atribución

El ensayo corto terminó con Explorer a 870 unidades de presupuesto del harness, sin reemplazo y con cero registros NTOSKRNL recuperados mediante la lista real de módulos de Winlogon. SFC estaba reubicado en `0x170000`; el observador inicial basado en `0x76980000` no era válido. El global de inicialización `SFC+0x10A50` era cero, por lo que esa ausencia temprana de actividad no descartaba SFC.

El ensayo largo terminó a 2.370 unidades del harness, 2.100 después de observar Winlogon, sin STOP. La sonda completó 8.527 rondas, 2.560 comprobaciones de texto, contadores COW/Interlocked 13.021 y 13.020, SORT y COPY; registró 300.114 ms del reloj invitado. NTOSKRNL mantuvo `edab…`, SFC mantuvo la DLL instrumental `e9c3…` y RAM volvió a coincidir en los 497 auxiliares. Estas cifras no son una comparación A/B de rendimiento con el ensayo original: cambiaron el arranque, el instrumental y la actividad concurrente de SFC.

El lector estricto no pudo leer el búfer largo por una PTE de transición `0x1165886`; registra **no disponible**, no cero eventos. Una lectura forense separada, sin certificar la propiedad de los PFN, encontró el marcador íntegro y cuatro registros coherentes: Winlogon PID 168, TID 232, dos `NtOpenFile` desde RVA SFC `0x494F`, seguidos por `NtClose` desde `0x3F5E`, todos con estado cero. El nombre registrado es relativo (`ntoskrnl.exe`): no resuelve por sí solo el directorio raíz ni demuestra que se abriera la copia instalada. No se registró una escritura que atribuya el reemplazo. El mismo análisis forense observa `SFC+0x10A50=1` al final largo, frente a cero en el corto; la diferencia temprana no demuestra un fallo permanente del instrumental. Evidencia estricta y diagnóstico se conservan en archivos distintos, `SFC-TRACE.json` y `SFC-TRACE-FORENSIC.json`.

El trazador no cubre dos cargas indirectas de punteros NtOpenFile/NtClose y filtra algunas respuestas nativas; sus límites están en `persistence/sfc-trace-r2/coverage.json`. Hay un trazador alternativo de seis entradas NTDLL preparado y probado en 36 casos de ABI simulada, **sin instalar ni validar en Windows**. Ninguna traza vacía absuelve al proceso. Los EVT de los nuevos ensayos contienen los cinco registros históricos de aplicación y ningún registro adicional que identifique al escritor; la búsqueda estructural en RAM/PAGEFILE del fallo original tampoco recuperó un evento nuevo.

### Hipótesis selectiva: alinear la fuente de recuperación

Se reconstruyó SP4.CAB conservando 158 miembros y verificando la extracción completa: 157 permanecen idénticos y únicamente NTOSKRNL cambia de v19 al kernel instalado `edab…`. El CAB resultante tiene SHA-256 `c57b0aeb3522c17570a31e998a2d9959bb45d279ba697adb1f4002ad8b10abb3`. La instalación se hizo solo en una nueva copia, con SFC original `6088929b…`, sin alterar SFCDisable, crear DLLCACHE, forzar un escaneo ni conectar la ISO.

Los **tres arranques en frío** llegaron a Explorer sin STOP. NTOSKRNL, NTDLL, KERNEL32, VGA, SFC y SP4.CAB conservaron sus seis hashes en cada intervalo; los tres finales de RAM coinciden con los 497 auxiliares recientes. Los sitios seleccionados observables fueron 380, 385 y 379; los restantes se clasifican individualmente, sin convertir páginas ausentes en coincidencias.

Cada arranque se detuvo 180 unidades del harness después de observar Winlogon (totales 450, 450 y 420). Son capturas detenidas y encendidos sucesivos, **no apagados limpios ni pruebas prolongadas**. En el tercer final, el análisis forense todavía observa `SFC+0x10A50=0`; el lector estricto no puede recorrer su lista de módulos por otra página de transición. Por ello, los tres arranques no certifican aceptación por WFP ni solución de persistencia. Falta probar esta variante con SFC nativo ya inicializado, carga completa, apagados limpios y reinicios. El primer intento del segundo arranque falló antes de lanzar la VM por reutilización del código generado del harness; se corrigió la recarga del módulo y se reanudó tras verificar el hash completo contra el CAS, sin confundirlo con un fallo invitado.

**La causa exacta y el escritor siguen abiertos.** SP4.CAB es una fuente candidata demostrada por identidad, no una atribución causal. No se ha desactivado globalmente la protección ni promovido una corrección. Los resultados consolidados, las capturas y los manifiestos están en `persistence/continuation-result.json` y `windows/am386-source-aligned-reboots`.

## Referencias y alcance

La ISO vigente continúa siendo `Windows 2000 - 386 installer v43 experimental.iso`, SHA-256 `b7b54cff46ba4a757c3f65923e67b9084da9a66931fd0697750c20883269493e`. «v59» identifica la investigación y sus artefactos, no una nueva ISO.

Se conserva el checkpoint funcional `../performance-v58/protected-am386-explorer/disk.img`, SHA-256 `832ec9db058ea049ccbea594c7442a6104cdfeceb21ff6b6bfec23d05f581d88`. Su hito certificado es Explorer con estado VGA `[1,1,3,1]` y trece sitios activados en una misma captura detenida. Es un estado de disco capturado al detener el emulador, no una suspensión completa reanudable ni un apagado limpio.

Todas las nuevas pruebas utilizan copias independientes, escritorio privado de 86Box nunca activado y ninguna ventana visible. No se ha utilizado QEMU. Se mantienen las restricciones del cargador. El diagnóstico de almacenamiento no modifica VGA.

Imágenes exactas analizadas:

| Imagen | SHA-256 |
|---|---|
| Núcleo reparado de la base funcional | `edab541dd609761620ae407d0275887203c9ea0a12f02e410ea77e6799dfa48e` |
| KERNEL32 utilizado por el piloto DIV10 | `a910aad800e041dd4f25f5838db57de674b4ef449eac79c1b513fe28a0a50ce6` |
| VGA con EngQuerySystemAttribute | `7489421f85d70249d1f427e627e4f73d7594a0b01847aa33907fd0f65f77952e` |
| Ejecutable privado 86Box 5.2 | `3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9` |

El código fuente local de 86Box ayuda a interpretar estructuras, pero no se afirma que se haya reproducido bit a bit la compilación del ejecutable.

## Compatibilidad y estabilidad del Am386

La preparación de `windows/am386-combined-resume` sustituyó únicamente el programa de inicio por `probe/probe.exe`; no escribió kernel ni VGA. Durante la ejecución apareció la sustitución del kernel descrita arriba. Su manifiesto conserva código C, argumentos y hash del compilador y del ejecutable.

La carga combina texto, BitBlt y StretchBlt con dos trabajadores que ejercitan vistas privadas COW y operaciones Interlocked. La fase de carga está programada para 300.000 ms del reloj invitado; el tiempo impreso al terminar incluye la espera de salida de los trabajadores. Después ejecuta SORT mediante CMD y COPY /B y verifica el contenido exacto. La observación posterior sin carga se contabiliza por separado: no es carga sostenida adicional.

Los seis formatos, operaciones raster e imágenes reflejadas disponen de pruebas anteriores v58. El bucle de seis formatos está desactivado en esta sonda combinada (`f < 0`): no se vuelve a atribuir esa cobertura a v59. Las comprobaciones por píxel de esta ejecución corresponden al texto.

No se certifica estabilidad general de Windows, funcionamiento SMP, todas las aplicaciones ni todos los caminos de COW por superar esta carga acotada. Tampoco constituye una comparación A/B de nuevos auxiliares: todavía no se han instalado esas alternativas.

La ejecución cerrada completó 135 rondas, 2.560 comprobaciones de texto por píxel, dos trabajadores COW/Interlocked con contadores 491 y 493, SORT y COPY con contenidos verificados. El reloj invitado registró 345.670 ms incluyendo la espera de los trabajadores. La observación total de 4.170 unidades del presupuesto del harness no equivale a tiempo de carga útil ni a una medida exacta del reloj de pared. El estado VGA `[1,1,3,1]` se recuperó, pero solo 11 de 13 sitios se verificaron al final: dos estaban en páginas de transición no admitidas por el lector. La atestación estricta rechazó correctamente el cambio de kernel en disco.

## Continuación SSA y DIV10 tras detectar la restauración

Se completaron dos nuevas tandas acotadas: 320,8 y 324,2 s. El estado final es 41 trabajos DONE, 94 DEFERRED y 19.882 PENDING, ninguno en ejecución, con 142 descubrimientos SSA en el último resumen. Las cifras de descubrimientos del último estado no son acumulativas: un timeout posterior de SSA puede sustituir el resumen del trabajo. La auditoría independiente conserva 220 resultados de núcleo, 218 con identidad de fuente, contrato y caché verificada; esos resultados incluyen 13.274 divisiones, 411 descubrimientos DIV y 43 permutaciones, con resultados heredados. No autorizan integraciones.

El nuevo contrato local de DIV10 demuestra mediante Z3 igualdad de registros completos, seis flags y dirección de lectura de la tabla bajo `EBX=10*EAX+EDX`. El CFG de entrada normal sitúa DIV y la guarda de nueve destinos como dominadores del salto indirecto. Se conserva un contraejemplo reproducible para una entrada interior sin esa relación. Esto no cierra entradas indirectas externas, observadores de código ni recuperación con direcciones de instrucciones trasladadas. Continúan **dos bytes potenciales, cero certificados y cero reutilizados**.

## Arranque DX2, CMOS y STOP 0x7B

La placa 4DPS reproduce `STOP 0x7B`, argumentos `F741B84C C0000034 0 0`. La cadena de arranque observada es `\ArcName\multi(0)disk(0)rdisk(0)partition(1)`.

La observación SiS496 verifica un dispositivo registrado y un callback del ejecutable exacto que lee el desplazamiento de la matriz PCI definido por el código fuente. Los registros efectivos son `58h=01h`, `59h=0Dh`, tanto al aparecer el núcleo como en el STOP. Según la implementación del chipset, ambos canales IDE están habilitados, sin intercambio, con bases 1F0h/170h. Esto no prueba por sí solo los enlaces finales de puertos, la entrega de IRQ ni la enumeración PnP de Windows.

`storage-diagnosis/driver-device-objects.json` compara las capturas detenidas. Se cruzan tipos, tamaños, módulos cargados, 28 punteros de despacho, nombres UNICODE y enlaces de propietario de cada dispositivo:

| Observación | Am386 en Explorer | DX2 en STOP |
|---|---:|---:|
| Objetos de dispositivo de `Disk` | 2 | 0 |
| Objetos de controladora ATAPI, tipo 4 | 2 | 4 |
| Objeto de disco ATAPI, tipo 7 | 1 | 0 |

Es evidencia estructural de que las capturas difieren en la materialización del disco. No es aún una prueba de la causa de la falta de enumeración. La ausencia de un candidato durante un barrido de páginas presentes tampoco demuestra que un controlador no exista. Una versión inicial exigía equivocadamente igualdad entre DriverSize y SizeOfImage redondeado; se conserva como `initial-exact-size-assumption.json` y no sustenta las conclusiones.

En SP3G, introducir F1 en el anillo del teclado BIOS superó el aviso de checksum, pero el BIOS indicó discos inexistentes y terminó en `DISK BOOT FAILURE`. El arranque frío con CMOS inicializada más tipo 47/CHS 4390×16×63 y checksum estándar volvió a cargar valores por defecto. La prueba de DEL en ese anillo tampoco abrió Setup: este mecanismo no reproduce necesariamente el tratamiento de DEL por IRQ1. **La inicialización CMOS no está resuelta.** Los recibos documentan las únicas escrituras, restringidas al anillo BIOS de copias privadas; no modifican código Windows.

Los bloqueos de BIOS se clasifican aparte del STOP real de Windows. Un instrumental incompleto no se interpreta como ausencia de hardware.

La repetición `dx2-4dps-observe-ports-r3` corrige un filtro que rechazaba `IDE_HDD_SHADOW=5`: el esclavo ausente comparte el taskfile del maestro. Encuentra los dos canales y veinte enlaces de puertos coherentes en cada una de las dos tablas, RVA `9193120h` y `9213120h`, tanto al aparecer el núcleo como en el STOP. La inspección estática del ejecutable registra treinta referencias compiladas a esas tablas y los prefijos de los callbacks; no convierte todos los desplazamientos de estructura en un certificado ABI completo. El maestro primario es HDD 0, geometría 4390 cilindros, 16 cabezas y 63 sectores; los canales indican IRQ 14/15. Los valores quedan en `IDE-stop.json`, con geometría normalizada en `IDE-compiled-bindings.json`. El campo histórico `CHS` de la captura lee, en realidad, el orden de estructura tracks/spt/hpc. Los intentos anteriores y sus lectores se conservan como evidencia del error de instrumental. La entrega real de IRQ, los recursos PnP y el motivo por el que Windows no crea el objeto Disk siguen abiertos.

## Auxiliares atómicos: SSA y medidas completas

El análisis contextual de los 103 sitios con XCHG de memoria encuentra convergencia posterior para 21 variantes de cuatro bytes y dos de cinco bytes; la referencia de seis bytes converge en los 103. El modelo sigue caminos condicionales, registros completos y parciales y usos derivados, y corta ante observadores de memoria/ABI cuando los estados aún difieren. Las dos oportunidades de redefinición de EDX están en RVA `14C411h` y `14C422h`. Los sitios `8CE88h` y `8F67Eh` quedan bloqueados por accesos intermedios a memoria.

Esto refina los 32 candidatos iniciales de flags y cuatro de EDX; no acredita automáticamente todas las entradas ni los fallos de las instrucciones sustitutas. Los detalles por sitio están en `atomics/context-SSA.json`.

Codificaciones medidas:

| Forma | Bytes | Instrucciones |
|---|---|---|
| Referencia de seis bytes | `89 D0 87 01 39 C0` | MOV EAX,EDX; XCHG [ECX],EAX; CMP EAX,EAX |
| Cuatro bytes | `89 D0 87 01` | MOV EAX,EDX; XCHG [ECX],EAX |
| Cinco bytes | `92 87 01 39 C0` | XCHG EAX,EDX; XCHG [ECX],EAX; CMP EAX,EAX |
| Comparador CLI/MOV | `9C FA 8B 01 89 11 9D 39 C0` | PUSHFD; CLI; MOV EAX,[ECX]; MOV [ECX],EDX; POPFD; CMP EAX,EAX |

PIT: 35 comparaciones, cinco modelos de CPU, 30 frentes de Pareto separados por contrato. Cada comparación utiliza la misma preparación y captura de salida; sus costes comunes están incluidos. Los ensayos aislados de cuatro/cinco bytes tienen condiciones iniciales explícitas, entre ellas EAX=EDX y flags aritméticos 44h. No se extrapolan a entradas arbitrarias.

| Modelo | Ahorro 4B aislada | Ahorro 5B aislada | Ahorro 4B + CMP posterior | Ahorro 5B + redefinición de EDX |
|---|---:|---:|---:|---:|
| Am386 DX-40 | 0,000 | −1,006 | 2,011 | −0,989 |
| Intel DX2-66 | 0,978 | −1,997 | 1,006 | −2,011 |
| Intel DX4-100 | 0,964 | −2,011 | 0,964 | −2,011 |
| AMD Am5x86-133 | 1,062 | −1,983 | 1,006 | −2,011 |
| AMD Am5x86-160 experimental | 1,006 | −2,011 | 1,006 | −2,011 |

Valores positivos indican ciclos del modelo ahorrados. El contraste de contextos en el Am386 impide atribuir un coste fijo a CMP. La sustitución del comparador CLI/MOV por la referencia XCHG reduce aproximadamente 9,001 ciclos en el modelo Am386 bajo IF=0; esto **no certifica** equivalencia de memoria, atomicidad o recuperación ni representa una medida del auxiliar protegido completo de Windows. El perfil 160 conserva su calibración experimental y no acredita hardware físico. `atomic-PIT/results.json` contiene tiempos, resolución, contratos y frentes completos. No se han presentado ciclos de manual ni ganancias dentro de Windows como si fueran estas mediciones.

## Fallos reales y observadores

Las ROM ejecutaron 80 casos: cuatro formas, cuatro modos y cinco modelos. Incluyen TF, fallos de lectura de instrucciones con reanudación, puntos de ruptura de ejecución y fallo de la página de datos. Se conserva el resultado de cada caso en `atomic-faults/results.json` y las capturas completas comprimidas y verificadas.

Los estados finales coinciden después de las redefiniciones comunes de EDX y flags. En el #PF del operando, CR2=87000h, la referencia CLI/MOV mantiene EAX=12345678h; las formas XCHG de cuatro/seis bytes presentan EAX=20, y la de cinco cambia EDX a 12345678h. Son diferencias arquitectónicas observadas, no pruebas de que un manejador concreto de Windows las observe funcionalmente. Su aceptación Performance exige demostrar la recuperación y los observadores realmente alcanzables. La certificación estricta permanece separada. Se mantienen las limitaciones del modelo para la entrega de ciertos breakpoints en 486.

No se ha demostrado una ruta que permita retirar MDL del manejador CMPXCHG8B de XP486. CLI no recibe un certificado de atomicidad de 64 bits, residencia, permisos, COW, NMI ni DMA. No se han trasladado implementaciones o certificados a otros núcleos.

## PUSHFD/POPFD y vivacidad de pila

Se clasifican los 897 PUSHFD y 1.000 POPFD reales de los 497 auxiliares:

| Función observada | Cantidad |
|---|---:|
| Guardado exterior de IF | 495 |
| Captura aritmética | 400 |
| Guardado en auxiliares de registros | 2 |
| Restauración exterior de IF | 990 |
| Restauración aritmética con IF/TF enmascarados | 8 |
| Restauración en auxiliares de registros | 2 |

Cuatro restauraciones interiores preceden INC, dos DEC y dos CMP. INC/DEC conservan CF; la redefinición parcial de flags no permite eliminar su entrada sin otra prueba.

Los dos pilotos CMP son:

| Sitio original | Auxiliar | Ventana candidata | Bytes potenciales |
|---|---|---|---:|
| RVA 12ECA3h | 32BFE0h | 32C344h–32C34Eh | 11 |
| RVA DE000h | 33A620h | 33A97Eh–33A988h | 11 |

Ambas ventanas contienen `FF 75 FC 81 24 24 FF FC FF FF 9D`: PUSH [EBP−4]; AND [ESP],FFFFFCFFh; POPFD. Les siguen CMP EAX,ECX y PUSHFD. Los auxiliares ejecutan CLI y CLD. Z3 demuestra equivalencia aritmética, pero encuentra diferencia en DF si el valor guardado lo tiene a uno. Bajo TF=DF=0 se demuestra la igualdad modelada de flags, admitiendo ambos valores iniciales de IF; esa precondición todavía no está probada en todas las entradas reales.

El análisis de pila compartido v61 muestra que la escritura residual puede morir en la sobrescritura común posterior, pero conserva un contraejemplo con observación por excepción antes de ella. Faltan cierres de alias, entradas, vida de pila y observadores pertinentes. **22 bytes potenciales, cero certificados y cero reutilizados.** El contraejemplo DF es intermedio; no afirma por sí solo que el retorno normal completo del auxiliar difiera.

`atomics/flag-elision-r2` es la evidencia vigente; el piloto inicial se conserva como histórico. Las cuatro nuevas regresiones incluyen el contraejemplo con el bit reservado 1 de EFLAGS correctamente establecido.

## Compactación, referencias y asignación de espacio

Se analiza el KERNEL32 exacto anterior y la función RVA `4D866h–4DA5Dh`. DIV10, en `4D922h`, pasa potencialmente de once a nueve bytes; DIV100, en `4D8A6h`, mantiene diez. El plan recalcula los nueve punteros de la tabla `4DA5Eh–4DA7Eh` y la reubicación `4D932h → 4D930h`.

Se corrigió un falso positivo del instrumental: tratar automáticamente el inicio de una región de ocupación como entrada de código hacía decodificar el operando de RET y datos de la tabla como saltos interiores. El analizador local versionado desactiva esa inferencia y conserva entradas explícitas demostradas. Dos regresiones impiden que una región de datos se convierta en raíz de código o que la ausencia de referencias directas cierre entradas indirectas. La evidencia inicial incorrecta se conserva con prefijo `initial-synthetic-roots`.

El nuevo inventario decodifica 95.529 instrucciones sin agotar el presupuesto de 250.000. Registra 39 referencias y doce referencias externas a la función: tres CALL y nueve punteros reubicados de la tabla. Persisten 3.290 sitios indirectos sin resolver en el alcance global; el certificado local no está cerrado. No se exige resolver indiscriminadamente todo el ejecutable si una prueba local suficiente puede acotar las entradas, pero aún no existe esa prueba.

El selector entero y el grafo de dependencias se reconstruyen para este SHA y dominio Performance/Am386. No seleccionan asignaciones. El sitio de intercambio seleccionado en el manifiesto es RVA B5E8h, fuera de la función DIV; no existe aquí un consumidor local XADD/CMPXCHG automáticamente demostrado.

**DIV10: dos bytes potenciales; cero certificados, cero reutilizados y cero bytes escritos en la imagen.** No se suman los potenciales de diferentes imágenes y contratos como si fueran una reserva asignable.

## Corpus y presupuesto

La base v58 se abrió en modo de solo lectura y se copió a un checkpoint v59 independiente. El tramo acotado usa un trabajador, arrendamientos compartidos de recursos, presupuestos progresivos de 30/90/180 segundos y caché persistente. No hay frecuencias dinámicas disponibles; la prioridad heredada de módulos es estática.

En 309,57 segundos, los estados pasan de 18 DONE, 68 DEFERRED y 19.550 PENDING a 21 DONE, 75 DEFERRED y 19.921 PENDING. La inscripción de 381 claves adicionales explica el aumento del universo de trabajos; no se presenta como una pérdida de resultados. Hay 197 barridos de solo lectura completos, distintos de DONE con las fases adicionales satisfechas.

El agregado conservado incluye 9.943 divisiones examinadas, 327 descubrimientos DIV/IDIV, 33 de permutaciones y 49 SSA. Incluye resultados heredados: no son todos descubrimientos de esta continuación. No hubo aciertos de caché en este tramo. Los timeouts quedan diferidos y no cuentan como pruebas. La gramática nueva de pila se aplicó al piloto separado, todavía no a todos los trabajos del corpus.

## Validación y conservación de pruebas

Se superaron 54 regresiones de clasificación de flags, referencias, SSA contextual, lectura pasiva de páginas, almacenamiento y compactación; después se superaron cuatro nuevas regresiones de DF y observación de pila. Las pruebas unitarias no certifican por sí solas el instrumental de estructuras IDE ni una instalación completa.

La lectura pasiva desde PAGEFILE.SYS se limita al contrato del núcleo exacto, tablas no PAE presentes y PTE software soportadas. Las páginas de prototipo, transición, demanda cero, tablas ausentes y grandes páginas no se inventan. El piloto protegido valida dieciséis mapas de VGA con trece sitios cada uno. Los hashes vinculan artefactos; la coherencia temporal exige además una captura detenida común.

Las diez ROM conservan veinte archivos completos comprimidos con verificación de ida y vuelta, sin filtrar sus contenidos. Mientras se conservan los originales, la compresión de trazas no se cuenta como espacio físico recuperado. El almacén de discos deduplica bloques SHA-256 de 1 MiB y verifica cada objeto y la imagen materializada.

Los discos privados se retiran después de cerrar las pruebas y conservar los datos necesarios, conforme a la elección explícita del usuario. Permanece el checkpoint funcional del Am386 y la ISO v43. Fuentes, Strict, informes, hashes y paquetes de recuperación no se retiran. La guía `../../documentation/maintenance-20261204/REGENERACION-Y-LIMPIEZA.md` y el paquete `maintenance-20261203` describen cómo regenerar ISO anteriores sin sobrescribir la activa.

## Prioridades siguientes

1. Identificar al escritor real de NTOSKRNL mediante una operación de reemplazo trazada, validar la inicialización completa del control SFC nativo y probar la fuente alineada bajo carga y apagados limpios. Mantener la copia del fallo protegida; las capturas actuales no autorizan retirarla ni promover una solución.
2. Resolver la enumeración del disco DX2 con enlaces de puertos, IRQ, recursos y caminos de detección ATAPI; cerrar la CMOS SP3G mediante una vía BIOS reproducible. No modificar VGA para el STOP anterior a su carga.
3. Probar precondiciones y recuperación reales de los 21/dos candidatos antes de A/B con auxiliares nuevos. Medir auxiliares completos, no extrapolar el coste de su núcleo aislado.
4. Completar los cierres locales de entradas, observadores y excepciones del compactador, y localizar un consumidor compatible antes de certificar espacio.
5. Continuar el corpus desde su checkpoint, asignando recursos según beneficio demostrado y sin perjudicar las pruebas de Windows.
