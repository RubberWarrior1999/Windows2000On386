# Windows 2000: dependencias de auxiliares atómicos v60

## Resultado y alcance

Se amplió el inventario local de **3.216 entradas atómicas únicas**, **2.594 transferencias XADD atómicas** y **1.196 sitios Interlocked**. El grafo contiene **8403 nodos y 9544 aristas**. Une control, lecturas de código, firmas, referencias compartidas y propiedad de intervalos. Los resultados de Server 2003 permanecen separados.

**No se autorizó ninguna integración. Espacio certificado libre, bytes reutilizados y reducción real de archivo/RAM: 0.** Las observaciones de activación proceden de componentes v58 controlados; no son capturas nuevas de Windows arrancado. Las pruebas SMT nuevas se etiquetan por su alcance. Los manifiestos históricos no se convierten en certificados nuevos.

## Unión física y retirada conjunta

| Inventario | Suma repetida por transferencia | Unión por imagen | Sobreconteo evitado |
|---|---:|---:|---:|
| Auxiliares atómicos | 1297823 | 1174945 | 122878 |
| Todos los auxiliares | 1431475 | 1308597 | 122878 |

Las regiones se unen dentro de una misma imagen identificada por SHA-256. Cuerpos idénticos en imágenes diferentes ocupan espacio independiente. Las 178 entradas compartidas del inventario anterior conservan todos sus sitios dependientes; la mayor reúne 55 sitios en DXTMSFT. Una entrada compartida no equivale a varios cuerpos físicos.

Los componentes fuertemente conexos agrupan dependencias mutuas y propietarios solapados. En las aristas confirmadas de este corpus **no se encontraron grupos con más de un auxiliar**. Esto no acredita ausencia de dependencias indirectas desconocidas. Los proveedores posibles entre imágenes se conservan como obstáculos de cierre; no se convierten en ciclos simultáneos demostrados.

Cada grupo enumera sitios que deben retirarse conjuntamente, referencias entrantes y su unión física. El modelo entero v60 incorpora esas aristas en **416 dominios imagen/CPU**. Los rangos de dependencia exigen que un recurso exista antes de consumirlo; un ciclo de productores no puede financiar su propia retirada. Referencias sin acción certificada bloquean el cierre. Se protegen por separado los **16 JMP de identidad de controladores y sus 16 cuerpos auxiliares**.

## Firmas Interlocked y lecturas de implementación

| Función importada | Contratos auxiliar/firma | Longitud de firma |
|---|---:|---:|
| InterlockedDecrement | 171 | 17 |
| InterlockedExchangeAdd | 2 | 15 |
| InterlockedIncrement | 208 | 17 |

Las 381 comprobaciones reales CMP/Jcc se leyeron de imágenes locales con SHA verificado. Z3 demostró que su aceptación coincide exactamente con el puntero esperado y una de las dos firmas declaradas. Se conservan el orden y anchura de las lecturas y las direcciones de los caminos de éxito y de retorno a la IAT. Las lecturas exitosas y el preámbulo get-PC existente son precondiciones; esta prueba no certifica fallos de lectura, cambios concurrentes del código, ABI del camino alternativo ni integración.

Las firmas reconocen acceso al argumento de pila, operación XADD, ajuste del resultado cuando corresponde y limpieza de pila RET 4/8. Admiten **LOCK F0 o NOP 90** en una posición concreta. El reconocimiento verifica una implementación conocida, no sólo su nombre importado ni una propiedad semántica universal. Un puntero o cuerpo distinto se dirige al camino alternativo existente. Los dos KERNEL32 locales son proveedores posibles, no una identidad simultánea de carga demostrada. La variante NOP no acredita por sí sola seguridad multiprocesador.

Para optimizar una implementación observada hay que mantener sus bytes reconocidos, o diseñar y demostrar una nueva lista de firmas ligada a versiones, actualizar todos sus consumidores y conservar el camino alternativo, las lecturas/fallos, la ABI y los contratos funcionales. No se elimina ninguna guardia por inferir que es redundante.

El análisis de flags incluye 15 consultas: Increment admite los flags de ADD; Decrement requiere conservar CF y AF. ADD −1, SUB 1 y DEC directos producen contraejemplos. **SUB 1 seguido de CMC** reproduce los flags del patrón XADD −1 / DEC, como ya hace el auxiliar inspeccionado. Esto no elimina las obligaciones de valor devuelto, atomicidad, excepciones y vivacidad del llamador.

## XADD compatible con 386

De las 2.594 transferencias atómicas: **2** tienen equivalencia condicional del extremo demostrada, **2590** no demuestran una redefinición completa antes de observar el registro y **2** carecen de imagen cruda verificable. Se revisaron además 27 transferencias XADD clasificadas como otras compatibilidades; dos corresponden a contratos históricos native_add de NTOSKRNL.

| Módulo | RVA de sitio | Bytes de ventana | Cuerpo auxiliar asociado | Evidencia previa |
|---|---|---:|---:|---|
| ntoskrnl.exe | `0x1e226` | 6 → 5 | 476 | Sí; se vuelve a demostrar el extremo |
| ntoskrnl.exe | `0x9fce4` | 6 → 5 | 476 | Sí; se vuelve a demostrar el extremo |
| nwlnkspx.sys | `0x152d` | 6 → 5 | 264 | No se hereda un certificado |
| tcpip.sys | `0x30ed5` | 9 → 8 | 275 | No se hereda un certificado |

Las propuestas preservan operandos, dirección, anchura y prefijo LOCK de la operación; sustituyen XADD por ADD y conservan el sufijo que redefine el registro. Z3 comprueba los ocho GPR completos y flags aritméticos finales; los demás flags no cambian. El modelo presupone la misma operación RMW exitosa. **No demuestra todavía permisos, COW, fallos, atomicidad física, orden de memoria, entradas alternativas ni rentabilidad PIT de estas ventanas.** Cambian las fronteras internas de instrucción bajo la línea experimental. Las dos candidatas atómicas nuevas caben en sus ventanas; sus 264 y 275 bytes de auxiliares siguen ocupados hasta cerrar todas las referencias.

## Cruce con aritmética medida y perfiles

Se reutilizan con procedencia explícita **104 pares y 520 mediciones CPU/par de v58**, correspondientes a 1.060 alternativas sitio/CPU. Hay **308** alternativas con ahorro positivo de bytes y del límite inferior de ciclos medidos; no son 308 sitios independientes ni ahorros acumulables. El cruce registra los auxiliares locales más cercanos, sus grupos de retirada y demandas de espacio. **6** alternativas positivas tienen auxiliares activos en esa misma imagen y perfil. La proximidad no certifica colocación ni alcance de saltos. No hay frecuencia por RVA medida para convertirlos en rendimiento global de Windows.

| Perfil | Transferencias atómicas activas observadas | Sitios ya nativos |
|---|---:|---:|
| am386-dx40 | 4031 | 0 |
| amd-am5x86-133 | 0 | 4031 |
| amd-am5x86-160 | 0 | 4031 |
| intel-dx2-66 | 0 | 4031 |
| intel-dx4-100 | 0 | 4031 |

Para 386 se investigan sustituciones compatibles. En los perfiles 486/Am5x86 el estado de componente v58 ya conserva los 4.031 sitios nativos; no se atribuye un ahorro nuevo a una restauración que no hace falta. No se heredan costes ni certificados entre perfiles. No se añadieron medidas PIT nuevas en v60.

## Reubicaciones: metodología de XP486, evidencia de Windows 2000

Se transfirió únicamente el inventario/planificador genérico PE32 i386, congelado y vinculado por SHA. No se trasladaron offsets, mediciones ni certificados XP. Hay inventarios locales válidos de **255 imágenes atómicas**; a1base.sys queda excluido de pruebas nuevas de imagen y reubicación.

Se hicieron copias sintéticas exclusivamente en RAM: instalar desvíos de laboratorio, neutralizar HIGHLOW de sus ventanas y restaurar bytes y reubicaciones originales. Se contrastó un cargador independiente con pefile, con bases positivas y negativas válidas:

- **ntoskrnl.exe**: 493 ventanas, 50 HIGHLOW retiradas y restauradas; 6 bases probadas.
- **dxtmsft.dll**: 56 ventanas, 56 HIGHLOW retiradas y restauradas; 7 bases probadas.
- **shlwapi.dll**: 1 ventanas, 1 HIGHLOW retiradas y restauradas; 7 bases probadas.

En NTOSKRNL se excluyó explícitamente el delta −0x2000000 porque produciría una base fuera del dominio de 32 bits. Las 550 ventanas y 107 HIGHLOW agregadas de estos ensayos no son nuevas restauraciones instaladas. Se conservaron tamaño y campos; se rechazaron reubicaciones parciales, duplicadas, solapadas, tipos no admitidos y adiciones sin evidencia nativa. Una ranura ABSOLUTE sólo sirve para la misma página salvo reconstrucción del directorio dentro de su presupuesto certificado.

Los selectores reales actúan **después** del cargador. No se puede guardar un E8/E9 efectivo en disco dejando sin revisión las HIGHLOW de la antigua instrucción FF15 u otro operando: el cargador podría modificar ahora el desplazamiento del salto. La introspección de .reloc y el resto de contratos siguen pendientes para cualquier integración.

## Limitaciones y validación

**a1base.sys conserva explícitamente su limitación:** sólo se usa la evidencia histórica de captura v58; no hay nueva lectura verificable del archivo ni nuevo certificado de imagen, reubicación o integración. pca200e.sys mantiene también su limitación de lectura en el inventario general. La coincidencia histórica no se presenta como evidencia fresca.

Pasaron **48 regresiones**, incluidas regiones duplicadas/solapadas, ciclos, propiedad por imagen, falta de certificados, dependencias circulares de capacidad, redefinición parcial, observaciones de memoria y límites de reubicaciones. Se conservan **400 consultas SMT activas: 391 UNSAT y 9 contraejemplos SAT**, sin UNKNOWN aceptados como pruebas. Son pruebas con distintos alcances, no certificados completos de sustitución. Los hashes de consultas y fórmulas se verifican sobre serialización LF reproducible.

La ISO v43 y el disco de referencia conservan sus SHA-256 tras una nueva lectura completa. No se modificaron binarios, selectores, ISO ni los 16 controles de identidad. No se ejecutaron instalación, arranque, escritorio ni pruebas nuevas de estrés/concurrencia. No se promociona esta línea experimental.

## Reproducción

Desde Downloads, con el Python 3.14 y dependencias locales existentes:

```text
python win2000-386-plan/atomic_graph_v60.py
python win2000-386-plan/atomic_contracts_v60.py
python win2000-386-plan/signature_matchers_v60.py
python win2000-386-plan/native_restoration_v60.py
python win2000-386-plan/allocate_atomic_v60.py
python win2000-386-plan/validate_atomic_v60.py
python win2000-386-plan/report_atomic_v60.py
```

Los comandos producen sólo informes, fórmulas y copias en RAM. No regeneran ni parchean ISO. Requieren los insumos locales v58/v59 y las imágenes identificadas en la procedencia. `XADD-sites.csv` contiene todos los offsets; `dependency-graph.json`, `interval-unions.json`, `actual-signature-matchers.json`, `local-space-cross-reference.json` e `integer-problems.json` conservan el detalle auditable. Las instrucciones históricas de regeneración de medios siguen en `documentation/maintenance-20261203`.
