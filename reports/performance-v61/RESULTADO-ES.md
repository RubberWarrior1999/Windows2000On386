# Windows 2000 Performance v61

Estado: continuación de v60 y FORWARD-ROLL, sin promoción ni modificación de ISO, Strict o checkpoints protegidos. Esta revisión aporta un sintetizador orientado a expresiones, un barrido parcial persistente, medidas nuevas en cinco perfiles y una revalidación de contadores dinámicos existentes. **El corpus completo y la estabilidad de Windows no están certificados.**

## 1. Síntesis LEA y código ya compatible con el 386

`synth_x86_perf_v61.py` no exige que el código contenga instrucciones incompatibles ni una LEA. Ejecuta simbólicamente tramos de registros, reconstruye hipótesis afines a partir de sus expresiones y exige UNSAT antes de generar ModR/M/SIB. Enumera codificaciones con base, índice y escalas, temporales y órdenes de varias salidas. La gramática nativa añade movimientos, operaciones booleanas, NEG, INC/DEC, desplazamientos y rotaciones. La búsqueda de eliminación de instrucciones y sustituciones internas compara después el tramo completo.

Se comprueban los ocho GPR completos, incluidos contenedores de escrituras parciales, y las seis banderas aritméticas al límite normal. Las hipótesis se someten a aritmética modular de 32 bits, sin presumir ceros en las mitades altas. La firma con entradas concretas es solo un filtro previo; cada alternativa aceptada recibe una consulta Z3 independiente. UNKNOWN, precondiciones imposibles, cambios de ESP y eventos de memoria no modelados no autorizan una transformación.

Las constantes del propio tramo se propagan por ejecución simbólica. Los hechos CFG/SSA que atraviesan bloques siguen en la cola de corpus existente; todavía no se incorporan automáticamente como precondiciones de este generador. El verificador admite condiciones explícitas, pero exige demostrar que son satisfacibles y conserva como obligación su validez en todas las entradas. Una bandera muerta indicada a la API tampoco se convierte en un hecho demostrado del programa.

El recorrido utiliza raíces, bloques, ambigüedades e información de reubicaciones del adaptador existente. Se excluyen instrucciones ambiguas y tramos que pisan fixups. Esto es evidencia de flujo conocido, no prueba de todas las entradas indirectas o de que cada byte sea ejecutado. Se estudian tramos de registros de hasta 64 instrucciones, incluidos tramos completos y reescrituras internas; no se afirma que se hayan demostrado funciones completas con pila, memoria y llamadas.

La primera pasada examinó 200 tramos en cinco imágenes distintas sin alternativas aceptadas. La segunda revisó 80 tramos en dos de esas imágenes con prioridad aritmética y generó cuatro sitios con cinco alternativas. Son **280 intentos**, no 280 ventanas únicas. El inventario tiene 19.240 entradas; su barrido no ha terminado. Los dos informes de progreso y las revisiones anteriores del generador se conservan.

## 2. Hallazgo real y gramática ampliada

En KERNEL32, RVA `3636Eh`, se encontró esta reducción:

```asm
lea esi,[ecx+eax]
and esi,3             ; eliminable en el tramo completo
neg esi
and esi,3
add ecx,esi
lea esi,[ecx+edx*8]
add esi,eax
```

La búsqueda descubrió la eliminación sin un patrón específico para módulo cuatro. La identidad modular es `(- (x & 3)) & 3 == (-x) & 3`. El ADD final redefine las banderas y la prueba compara todos los registros y flags finales. Se conserva un contraejemplo del estado intermedio: antes de NEG, `x` y `x & 3` pueden ser distintos. Los observadores asíncronos, entradas, lectura de instrucciones y compactación siguen abiertos.

Fuentes independientes encontradas:

| SHA-256 de imagen | Ubicación | Resultado |
|---|---|---|
| `8f308c70a458d5b9742181df8003942c71cb1621a8d05e25b89d45201c52d3d6` | KERNEL32 `3636Eh` | Tres bytes potenciales |
| `e58cb4204a7c870200149aa97ac16edf376d7480187173c991859de79f7f339c` | KERNEL32 `3636Eh`, ventana interior `36371h` | Mismo AND eliminado; no duplicar el ahorro |
| segunda imagen anterior | `11D41h` | Dos órdenes equivalentes de tres LEA, igual tamaño; ciclos pendientes |

Las dos imágenes pertenecen a variantes del laboratorio v57. **No son el KERNEL32 activo `a910aad8…`**. No se trasladan a él offsets ni certificados. Las dos alternativas de orden de LEA conservan las salidas, pero no se midieron en su contexto concreto; se mantiene su orden original.

Nueve regresiones del sintetizador comprueban flags vivos frente a LEA, contrato explícito de flags muertos, registros parciales, producto modular IMUL/LEA, CF en INC, barrera de memoria, precondición imposible, reducción de un tramo sintético de 22 instrucciones y hash de los bytes de consulta escritos. Junto a retención y forward-roll pasan 18 pruebas.

Se detectó y corrigió un defecto de serialización: los identificadores iniciales de consulta se calculaban sobre texto LF, mientras Windows escribía CRLF. Las 58 consultas originales se conservaron y se reprodujeron en `proofs-canonical` con bytes LF y hash verificado. Sus resultados SMT se repitieron y las cinco alternativas del corpus se vincularon a resultados UNSAT. `proof-serialization-audit.json` conserva la correspondencia y los hashes de ambos formatos; las pruebas futuras escriben bytes y comprueban el digest real. Los informes antiguos identifican la consulta canónica, no los bytes CRLF del archivo inicial.

## 3. Mediciones PIT y Pareto por CPU

Se midieron 24 familias sintéticas y la secuencia real KERNEL32 anterior en Am386 DX-40, DX2-66, DX4-100 y Am5x86-133/160. Hay **150 comparaciones**, de las cuales 25 son controles idénticos, y **125 frentes de Pareto por contrato**. La calibración relativa 133/160 pasó la comprobación del instrumental; no acredita hardware físico.

Las ROM se dividieron en cuatro lotes sintéticos y uno real porque la primera ROM conjunta excedió el tamaño admitido. Ese fallo ocurrió antes de ejecutar el emulador; no fue un fallo de Windows. Cada lote contiene control de reloj. La recolección empleó como máximo dos trabajadores con admisión compartida de recursos, escritorios privados nunca activados y ninguna ventana visible.

La medida incluye la secuencia comparada con su preparación y contexto explícitos, más preparación, temporización y captura comunes del harness. Los deltas pareados son la magnitud principal. Son ejecuciones **CPL0, IF=0, con entradas concretas del benchmark**; no son costes de auxiliares completos, RAS, planificación, Ring 3 ni Windows. La equivalencia formal para todas las entradas no demuestra un coste independiente de los valores de entrada.

| Secuencia real KERNEL32 `3636Eh` | Ciclos ahorrados del modelo | Resolución de dos ticks | Bytes potenciales |
|---|---:|---:|---:|
| Am386 DX-40 | 2,0114 | 0,0670 | 3 |
| Intel DX2-66 | 1,0057 | 0,1117 | 3 |
| Intel DX4-100 | 1,0057 | 0,1676 | 3 |
| Am5x86-133 | 0,9498 | 0,2235 | 3 |
| Am5x86-160 experimental | 1,0728 | 0,2682 | 3 |

Esta medida está vinculada a la primera imagen de la tabla y a los bytes del tramo. No equivale a ejecutar toda la función o a medir cuántas veces se usa en Windows.

En Am386, TEST/CMP ahorra un byte sin mejora temporal resuelta; XOR/SUB para poner a cero no muestra ventaja. INC y DEC ahorran dos bytes en las codificaciones comparadas, pero su delta temporal no supera la resolución. La plantilla `MOV EDX,ECX; ADD EDX,EAX` frente a LEA ahorra un byte y da delta cero. NEG con CMP posterior y la simplificación booleana ahorran unos dos ciclos; la rotación fusionada y la permutación con XCHG rondan un ciclo bajo sus contratos. Por tanto, menor tamaño no se clasifica automáticamente como mayor rendimiento.

Se conservan flags muertos por familia: AF para TEST/CMP y XOR/SUB, CF para INC/DEC y las seis banderas para las plantillas LEA que no preservan su resultado aritmético anterior. En los contextos con CMP o MOV común se conserva ese contexto real de la plantilla. Los datos completos, hashes de resultados brutos, resolución, contratos y frentes están en `catalog-final.json` y `PIT.csv`.

## 4. Espacio y consumidores

`space-producers.json` deduplica la ventana principal y su ventana interior: ambas eliminan los mismos bytes `36371h..36374h` de una imagen. Hay un productor potencial de tres bytes en cada una de dos versiones distintas, no seis bytes disponibles en una instalación. Los reordenamientos LEA de igual tamaño no producen espacio.

No se ha cerrado el mapa de entradas y referencias ni se ha vinculado un consumidor XADD/CMPXCHG seguro. **Nuevos bytes certificados: 0; asignados: 0; reutilizados: 0.** Los 24 bytes potenciales anteriores de DIV10/restauración de flags conservan sus propios hashes y obligaciones; no se suman como un nuevo hueco contiguo ni se trasladan a estas imágenes.

## 5. RAS y operaciones atómicas

Se mantiene la prioridad de XCHG de memoria y operaciones LOCK nativas cuando satisfacen todos sus contratos. Las alternativas LEA verificadas reducen cálculos privados; no sustituyen una operación atómica de memoria. Los contratos RAS de 32 bits conservan dirección y temporales estables, recarga al reiniciar, una sola escritura final, permisos, COW, recuperación y observadores cerrados.

No se instaló RAS, no se midió su coste total ni se encontró un dominio concreto que cierre forward-roll de 64 bits. Permanecen los contraejemplos de publicación partida, igualdad de registros sin invariante de memoria, ABA y reinicio con entradas destruidas. Se conserva el manejador general de CMPXCHG8B y sus protecciones.

## 6. Perfil dinámico y prioridades

Se revalidó una captura existente de la línea DXT mediante el validador y los hashes del log, resultado de arranque, instrumental y configuración Am386. El log bruto conservaba un campo inicial `frequency_qualified=false`; el resultado de validación posterior y la nueva repetición cierran únicamente el contrato finito descrito aquí.

Durante la creación de 160 objetos del componente se observaron 224 llamadas, 224 por la ruta reconocida y cero por fallback. Siete de los 55 consumidores registraron 32 llamadas cada uno; los demás tuvieron cero en ese intervalo. No son frecuencias por segundo ni del escritorio completo. Tampoco hay cruce por consumidor/ruta que permita atribuir cada contador a un coste de camino particular. Esta es revalidación de evidencia existente, no un nuevo arranque v61.

Los hallazgos KERNEL32 nuevos y las instrucciones incompatibles del núcleo siguen sin contador dinámico cualificado. No se considera cero un dato ausente. El criterio de rendimiento acumulado será la suma de llamadas por delta del coste completo, con identidad de imagen, CPU, sitio, contrato y carga concordantes. No se multiplica el contador DXT por costes sintéticos LEA ni se inventa frecuencia a partir de prioridad estática.

## 7. Continuidad de Windows y corpus

La cola v61 es una bifurcación SQLite de v60, con recibos retenidos. La tanda de 189,34 segundos cerró con 47 DONE, 103 DEFERRED y 19.867 PENDING, sin trabajos en ejecución. Los recibos conservan 13.276 divisiones, 417 hallazgos DIV, 43 permutaciones y 172 SSA, incluyendo herencia y resultados parciales. Son máximos por trabajo/contrato, no una unión única ni una certificación de candidatos. Un timeout posterior no borra los recibos completos.

`continuity.json` conserva por hash las obligaciones anteriores. No hubo nueva ejecución de Windows en esta continuación. Permanecen abiertos:

- Inicialización completa de SFC, carga que quedó sin terminar, atribución positiva del reemplazo NTOSKRNL y ciclos de apagado limpio/reinicio. No se desactiva WFP ni se repite desde cero un ensayo que pueda continuarse desde su copia.
- A/B serial del Am386 con estado inicial idéntico, actividad de SFC/Winlogon, esperas, paginación, disco y relojes medidos por fase. La diferencia histórica no se atribuye al kernel.
- Cadena de IRQ14/15, solicitudes ATAPI completadas y objetos Disk en 4DPS, y aceptación reproducible de CMOS/entrada BIOS en SP3G. No se modifica VGA.
- Los 21 candidatos XCHG de cuatro bytes, dos de cinco, las restauraciones previas a CMP y DIV10. Sus contratos de memoria, entradas, recuperación y observación siguen independientes.

## 8. Herramienta genérica y reproducción

La separación actual permite reutilizar adaptadores de binarios/CFG, semántica de registros y flags, generador, pruebas SMT, costes por CPU y mapa de productores. La ISA implementada aquí es x86 de 32 bits compatible con el 386. Hay presupuestos de nodos/tiempo, límite de instrucciones y margen configurable de tamaño en la API; todavía no es un superoptimizador completo de funciones con efectos de memoria ni admite asumir contratos de otra arquitectura.

`scan_synthesis_perf_v61.py` continúa por imágenes ya terminadas, sin sobrescribir sus resultados. `--revision` permite conservar una revisión de búsqueda distinta; la primera y r2 permanecen separadas. El corpus SSA se continúa con `corpus_resume_perf_v61.py --seconds 180`; no repetir `--prepare`. Las ROM y resultados existentes no se sobrescriben: las repeticiones requieren etiquetas nuevas revisadas. Las revisiones exactas de generador y PIT se conservan en `sources` y en el paquete verificado.

Cada certificado futuro debe identificar imagen, offsets, precondiciones, observables, CPU y versión del modelo. Los métodos pueden trasladarse a NT4, XP y Server 2003; los certificados, offsets, frecuencias y decisiones de integración no se trasladan automáticamente. Las referencias protegidas y los paquetes v60/FORWARD-ROLL se vuelven a verificar al cerrar esta revisión.
