# Windows 2000 Performance v62

5 de diciembre de 2026, Caracas. Primer piloto real de KERNEL32 en memoria privada superado, con aprobación global todavía pendiente. No se modifica Strict, la ISO v43 ni los checkpoints protegidos. Esta revisión no constituye una nueva ISO ni una promoción de Windows.

## Binarios realmente utilizados

`active-inventory.json` identifica nueve archivos extraídos de la instalación protegida, con ruta de huésped y SHA-256 completo: NTOSKRNL, NTDLL, KERNEL32, USER32, GDI32, HAL, WIN32K, MSVCRT y VGA. Se distinguen esa identidad en disco y las huellas del kernel ejecutado en RAM.

El barrido inicial hizo 145 intentos acotados en esas nueve imágenes. Encontró cuatro ventanas NTDLL y dos HAL. La comprobación dirigida confirmó además la identidad modular de v57 en el **KERNEL32 activo `a910aad8…`**, RVA **3636Eh**. Que un barrido acotado no seleccione una ventana no demuestra su ausencia. Tampoco demuestra ausencia de oportunidades en NTOSKRNL, USER32 o GDI32.

`active-synthesis`, `pilots/audit.json` y `priority-pilots/result.json` conservan bytes, estados, consultas y contratos abiertos. La nueva fase prioritaria volvió a derivar propuestas en las mismas siete ventanas; sus 25 alternativas no son 25 productores de espacio distintos.

## Álgebra, generación y presupuestos

Se verificaron 30 casos de lemas parametrizados de 8, 16 y 32 bits. Para una máscara `m` que satisfaga `m & (m+1) == 0`, incluyendo cero y todos unos, son válidas las identidades de negación, suma y resta enmascaradas. No se limitan a la constante 3. XOR enmascarado e idempotencia de AND tienen además sus dominios arbitrarios correspondientes. Hay nueve contraejemplos SAT que impiden generalizar negación/suma/resta a cualquier máscara. Son relaciones de valores; no sustituyen el análisis de flags y entradas del código real.

La fase nueva comprueba eliminaciones individuales y síntesis afín de múltiples salidas antes de expandir la gramática amplia. Los resultados tempranos se conservan y la búsqueda restante queda declarada diferida. Una regresión anterior podía agotar cuatro segundos de pared en preparación sin llegar a comprobar una alternativa sencilla; se conservaron los intentos fallidos y se corrigió el orden de trabajo, sin convertir el agotamiento de presupuesto en prueba SMT. El primer intento coincidente tiene un suelo explícito de una consulta tras la preparación; el solver mantiene su timeout y se registra cualquier exceso del presupuesto blando.

La caché SQLite incorpora bytes, ISA/modo, flags observables, precondiciones, versión Z3/Capstone y hashes de los modelos. Una reproducción explícita obtuvo 25 aciertos persistentes. Un acierto sólo reutiliza matemáticas de registros: nunca certificados de entradas, memoria, costes ni instalación. Los recibos nuevos separan contadores por invocación; el último contador de una ejecución no representa un total histórico.

Se mantienen hechos de bits conocidos del CFG y las precondiciones condicionales entre bloques. Todavía no existe una certificación general de todas las entradas indirectas ni un optimizador completo de funciones con memoria. El análisis conservador compara los ocho registros completos y las seis banderas; no presupone vivacidad muerta para aprobar candidatos.

## Candidatos concretos

### KERNEL32: misma ventana, sin mover el código posterior

La secuencia de registros comienza en RVA 3636Eh. La modificación efectiva puede reducirse a **ocho bytes**, RVA **36371h**, offset de archivo **35971h**:

```asm
; Original: 83 E6 03 F7 DE 83 E6 03
AND ESI,3
NEG ESI
AND ESI,3

; Alternativa: F7 DE 81 E6 03 00 00 00
NEG ESI
AND ESI,00000003h  ; inmediato de 32 bits, codificación 81 /4
```

La siguiente ADD en 36379h conserva su dirección y redefine las banderas aritméticas. La prueba con ese observador y la prueba de la ventana completa de 18 bytes comparan todos los registros y las seis banderas finales. No se atribuye un valor definido a AF justo después de AND. No se añaden accesos a memoria, NOP, saltos ni selectores. La equivalencia no exige restringir los bits superiores de los registros.

Las entradas antiguas sensibles son 36374h y 36376h. Entrar en esos puntos del código nuevo puede decodificar `OUT` o un `ADD` sobre `[EAX]`, frente a instrucciones de registro antiguas. La regresión permanente impide confundir la prueba del extremo con una prueba de entradas interiores. La auditoría no encontró transferencias directas, exportaciones ni punteros HIGHLOW interiores conocidos, ni reubicaciones que atraviesen la ventana. Eso no cierra entradas calculadas externas ni observadores de código. El piloto sigue sin autorizar una instalación global.

### NTDLL: negaciones redundantes y registros parciales

En `6ae6e14a…` aparecen los sitios 15E20h, 16096h, 161E4h y 1B19Fh. Tres contienen variantes de:

```asm
AND CX,8000h
SUB CX,8000h
NEG CX
```

Tras AND/SUB, CX sólo puede ser cero u 8000h y NEG conserva también las seis banderas producidas por SUB. Z3 demuestra la eliminación conservando los contenedores completos de 32 bits. Entrar directamente en NEG sin las banderas y el prefijo necesarios produce contraejemplos; conocer solamente CX no basta.

En la función exportada `RtlAbsoluteToSelfRelativeSD`, 1608Eh–160C1h, NEG está en 160A0h. Sustituir sus tres bytes por `LEA CX,[ECX]` mantiene fronteras bajo el prefijo válido, pero no acreditó mejora de ciclos. Suprimir NEG recupera tres bytes potenciales y cambia fronteras. No se aplica esa compactación al NTDLL del sistema.

### HAL y vida del espacio

Las ventanas 14226h y 143A6h admiten dos LEA y un CMP mediante síntesis conjunta. La primera pasa de 13 a 9 bytes; la segunda, de 12 a 10. Ambas están en **INIT**, una sección descartable y escribible. Se necesitan frecuencias de arranque y cierre de posibles usos como plantilla; no se atribuye beneficio al escritorio ni se asigna su espacio a consumidores permanentes.

## Codificaciones de longitud exacta

El generador usa programación dinámica por longitud para combinar ModR/M, SIB con/sin índice, desplazamientos explícitos y formatos 81/83/acumulador de las operaciones inmediatas. Conserva el signo de los inmediatos y nunca codifica ESP como índice. No introduce instrucciones de relleno.

Generó cuatro alternativas HAL de 13 bytes y dos KERNEL32 de 18 bytes, con prueba posterior de cada secuencia completa. Sus direcciones exteriores son iguales; las fronteras internas pueden cambiar. Ese hecho simplifica el trabajo de reubicación, pero no certifica automáticamente entradas interiores, excepciones ni observadores. `exact-layout.json` conserva esas diferencias.

## Costes PIT independientes del rendimiento de Windows

Se completaron dos tandas de cinco perfiles: 75 pares de resultados, incluidos diez controles, y 65 comparaciones no triviales. Hay 16 registros por par, semillas fijas y comprobación completa del extremo de registros/flags. Son ROM privadas en CPL0, IF=0, modelos intérpretes de 86Box; no hardware físico, costes Ring 3 ni tiempo completo de APIs Windows.

| Secuencia | Am386 DX-40 | DX2-66 | DX4-100 | Am5x86-133 | Am5x86-160 experimental |
|---|---:|---:|---:|---:|---:|
| KERNEL32 compacto, 3 bytes menos | 2,0114 | 1,0057 | 1,0057 | 0,9498 | 1,0728 |
| KERNEL32 de longitud exacta | 2,0114 | 1,0057 | 1,0057 | 0,9498 | 1,0728 |
| HAL 14226h compacto, 4 bytes menos | 1,9779 | 2,0394 | 2,0114 | 1,9556 | 2,0114 |
| HAL 14226h de longitud exacta | 0,0000 | 2,0114 | 2,0114 | 1,9556 | 2,0114 |

Valores: ciclos ahorrados por fragmento y modelo, no mejora acumulada de Windows. La resolución de dos ticks va de 0,0670 a 0,2682 ciclos según el perfil. Eliminar NEG CX ahorra aproximadamente 3,99 ciclos en Am386 y 3 en los demás modelos; la LEA de tres bytes no demuestra ventaja. HAL 143A6h compacto no demuestra ahorro de ciclos en Am386 y conserva su original como preferencia de rendimiento. El frente de tamaño permanece disponible para un consumidor futuro certificado.

Los catálogos JSON/CSV/Markdown separan los contratos de extremo, mismas fronteras y misma longitud exterior. El modelo Am5x86-160 superó el control relativo 133/160, sin acreditar un procesador físico. No se supone que las codificaciones más largas o con menos instrucciones tengan el mismo coste.

## Windows real, persistencia e instrumental

La continuación nativa independiente desde el disco v60 con SP4.CAB alineado completó una captura de 1.440 segundos del harness, 1.502,55 segundos anfitriones incluyendo recuperación. Explorer fue observado. La carga hizo 318 rondas, 2.560 comprobaciones de píxeles y 1.019/1.013 iteraciones de los dos trabajadores COW/Interlocked, con PASS de texto, carga sostenida de 302.168 ms invitados, ordenación y copia. Son iteraciones del programa, no todos los fallos COW ni todas las operaciones atómicas del sistema. La pantalla actual era de 4 bits; no se sustituyen por este resultado las pruebas pendientes de seis formatos y estabilidad prolongada.

Los 4.844 archivos de extensiones de componentes en ambas instalaciones conservaron su identidad. La huella de RAM confirma los 497 cuerpos auxiliares recientes: ninguno coincide con los cuerpos v19. Se verificaron 351 sitios seleccionados, uno de referencia y 145 sitios no disponibles mediante ese lector presente; no se afirma que todos los sitios fueran legibles o ejecutados. VGA conserva `[1,1,3,1]` y los trece sitios en una observación coherente de sesión respaldada por PAGEFILE.

En la captura final de esa carga, el indicador SFC 10A50h era cero. En una copia de carga menor llegó a uno, sin deriva de DLL del sistema. Se compararon 144 fragmentos ejecutables nativos legibles sin diferencias, excluyendo explícitamente el IAT del cargador; 44 quedaron no disponibles. La comparación inicial sin excluir el IAT se conserva y no se presenta como modificación de código. El indicador no demuestra por sí solo progreso de todos los vigilantes ni protección completa. El registro offline conserva `SFCDisable=0`.

El responsable de restaurar v19 continúa sin una operación positiva atribuida a PID/TID. No se declara resuelta la persistencia bajo carga posterior a la inicialización completa, apagados limpios y varios reinicios. No se desactiva SFC globalmente.

El instrumental inicial tenía una suposición incorrecta: buscaba ejecutables y registros en C:, mientras esta instalación utiliza **D:\WINNT.1**. Los marcadores intactos de r1–r3 no rechazan ningún candidato. La lectura del hive, la comprobación de la carpeta Startup y la ejecución corregida se conservan. La hipótesis inicial sobre la ausencia de una sección `.data` no quedó demostrada y no se adopta como causa.

En r4, con unidad obtenida por API, NTDLL verificó los bytes cargados y completó 192 pares y 256 fallos reparados, con cero diferencias de estado/salida. El límite de captura llegó antes del final del registro y del inicio de KERNEL32. El registro anterior forzaba un vaciado de archivo por fragmento de texto; se agrupa ahora por línea. Ese coste no es una medición de aceleración o regresión del código candidato.

En r5, NTDLL cerró con **PASS y salida cero: 192 pares, 256 fallos reparados y cero diferencias**, incluyendo registros parciales, contenedores completos, flags y estado registrado antes de reanudar las lecturas. Se ejecutaron copias privadas de la función de 52/49 bytes; el NTDLL instalado no cambió. No constituye una certificación general de todas las excepciones, entradas ni observadores.

El primer A/B/A de KERNEL32 atestiguó las tres entradas, el aislamiento COW y la restauración, pero el comprobador falló ocho veces en cada fase, también en el original. `resource-oracle.json` conserva la causa: `FindResourceExA` llama al conversor 815Ah, que usa `RtlUpcaseUnicodeChar` en 81FAh. El recurso almacenado como `V62_Name` se consultaba normalizado a `V62_NAME`. Los datos binarios finales de ambos recursos coincidían con lo esperado. Se conserva ese ensayo como regresión del instrumental; no se cambia la consulta de recursos de Windows ni se rechaza la aritmética por ese resultado.

En **r6**, usando `V62_NAME`, el A/B/A real de KERNEL32 terminó con **PASS y salida cero**: ocho casos originales, ocho con la alternativa y ocho tras restaurar, con recursos de identificador entero y nombre, tamaños y alineaciones distintos. Cada fase atestiguó al menos una entrada real mediante un breakpoint privado en el sitio; se restauró el opcode para ejecutar el cuerpo original o nuevo. El hijo mantuvo los ocho bytes originales y el padre restauró los suyos. La captura se detuvo al finalizar el lanzador, a los 720 segundos de observación, sin STOP.

La integración efectiva fue exclusivamente **ocho bytes de la página de código COW del proceso de prueba**, en el KERNEL32 activo, RVA 36371h. Los DLL del sistema en disco permanecieron intactos; el único ejecutable adicional producido durante el ensayo fue la copia de recursos prevista. No se contabiliza ese archivo como deriva del sistema. No hubo parche KERNEL32 instalado globalmente, modificación de ISO ni retirada del manejador general.

`pilot-result.json` vincula explícitamente el PASS NTDLL de r5 y el PASS KERNEL32 de r6: no finge que ambos pertenecen al mismo arranque. El piloto valida este dominio finito y permite continuar la investigación. **Entradas indirectas globales, observadores de código, TF/#DB completo, A/B de rendimiento Windows y estabilidad prolongada siguen abiertos.** Por ello no se promueve el parche.

Las capturas de reloj usan el acceso exacto de KERNEL32 a SystemTime y el lector con identidad de PFN. Dan fecha de diciembre de 2026; las fechas 1992 del antiguo Dr. Watson no describen el reloj actual. La configuración invitada tiene bias 300/Eastern, frente a UTC−4 del anfitrión; hay una diferencia de origen temporal que debe separarse del ritmo del reloj. Los puntos finales y mtimes no calibran una frecuencia ni explican causalmente las grandes diferencias históricas de rondas. Falta el A/A y A/B/A de sistema serial con instantáneas iniciales, NVR, programa y presupuesto idénticos, midiendo tiempos de hilo, paginación, disco y actividad SFC.

## Espacio, corpus y líneas conservadas

Hay **20 bytes potenciales nuevos** repartidos entre siete ventanas sin solapamiento dentro de cada SHA: 11 NTDLL, 6 HAL y 3 KERNEL32. Los 24 heredados de DIV10 y restauraciones de flags se mantienen aparte. La suma contable de 44 no es capacidad contigua ni certificada. **Certificados: 0; asignados: 0; reutilizados: 0; reducción real de archivo/memoria: 0.** Las variantes de longitud exacta recuperan cero bytes y no se suman a las compactas del mismo productor. No se ha eliminado ningún auxiliar ni trampolín.

El corpus v62 se bifurcó mediante backup SQLite sin modificar v61. Un trabajador con presupuesto progresivo y cierre de 198,44 segundos dejó 54 DONE, 106 DEFERRED y 19.857 PENDING, sin RUNNING. Los recibos retienen máximos por trabajo: 13.349 divisiones, 423 descubrimientos DIV, 43 permutaciones y 228 SSA. Respecto al punto heredado son +73, +6, +0 y +56 en esos máximos; no son una unión única de candidatos nuevos ni certificados. Los timeouts posteriores no sustituyen los recibos anteriores. El inventario de 19.240 entradas del sintetizador no se declara completado: el pase activo acotado y la cola SSA se contabilizan por separado.

No hay frecuencias representativas nuevas para NTOSKRNL, NTDLL, KERNEL32 o HAL. El primer breakpoint de un piloto sólo atestigua entrada, no cuenta todas las ejecuciones. Los contadores DXT no se extrapolan. Los consumidores XADD/CMPXCHG, los 21 candidatos XCHG de cuatro bytes, los dos de cinco, DIV10, restauraciones de flags, IRQ/ATAPI del STOP 7Bh y CMOS SP3G conservan sus obligaciones. No hubo un nuevo arranque 486 certificado en esta revisión.

RAS32 y las sustituciones LOCK/XCHG permanecen independientes de esta aritmética de registros. No se instala RAS ni se sustituye genéricamente CMPXCHG8B por dos escrituras; el manejador y las protecciones generales permanecen.

## Reproducción y recuperación

Desde `C:\Users\user\Downloads\win2000-386-plan`, `python verify_perf_v62.py` reproduce las regresiones y consultas vinculadas. El cierre actual pasa **24 regresiones, 30 consultas únicas de sitios y 30 casos de lemas**. `research_priority_perf_v62.py` y los constructores de VM/ROM rechazan destinos existentes; para repetir, bifurcar explícitamente carpetas y etiquetas, conservar el origen SHA y no borrar los recibos. `exact_encoding_perf_v62.py` vuelve a generar su vista de codificaciones. Los catálogos se exportan mediante `export_catalog_perf_v62.py` y `export_exact_catalog_perf_v62.py`. El corpus continúa con `corpus_resume_perf_v62.py --seconds 180`, sin repetir `--prepare`.

Las ROM se construyeron con `perf_active_pit_v62.py build` y `perf_exact_pit_v62.py build`; sus dispatchers usan exclusivamente escritorios privados ocultos y el ejecutable 86Box identificado por SHA. Las rutas activas, precondiciones y costes nunca se importan como certificados a otro binario o proyecto.

Los manifiestos CAS v62, páginas comprimidas verificadas, configuraciones, NVR, fuentes de probes y capturas detenidas permiten reconstruir las copias de laboratorio. No se reanuda RAM como si fuese un apagado limpio. El paquete v62 congela la cola y verifica cada miembro al volver a leer el ZIP; emulador, ROM, imágenes y dependencias externas están identificados aparte.

La ISO vigente continúa siendo v43. v62 no tiene un manifiesto de instalación promovido y no genera una ISO candidata. La regeneración histórica permanece en `documentation/maintenance-20261203/iso_recovery.py` y su guía/paquete verificados. No ejecutar recuperación sobre la ISO activa ni reutilizar un preparador histórico sin sus guardas. `protected-verification.json` comprueba hashes completos de los dos discos protegidos, la ISO y los paquetes v60/v61 anteriores.

Prioridad siguiente: completar el piloto real y sus contratos globales; medir frecuencia y A/B de componentes sin instrumental intrusivo; validar SFC nativo bajo carga después de inicializarse y con apagados/reinicios; cerrar entradas/observadores antes de asignar espacio. Se conserva el original donde no hay una mejora demostrada.
