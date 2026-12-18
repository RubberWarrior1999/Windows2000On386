# Superoptimización experimental55 — resultados

La búsqueda y los componentes de laboratorio están validados en su alcance indicado. **No hay promoción de sistema ni ISO nueva**: falta una base Windows instalada que complete el arranque y las pruebas de aplicaciones, estabilidad y rendimiento.

## Alcance y búsqueda automática

Inventario completo de 3,310 imágenes ({'PE32': 3209, 'NE': 62, 'LE': 2, 'DOS-MZ-initial16': 25, 'DOS-COM-initial16': 12}) y 90,906,933 instrucciones decodificadas linealmente. Se contaron ventanas de3 a16 instrucciones sin exigir LEA. Los datos/tablas decodificados siguen siendo descubrimientos, no código aprobado.
La fase conocida por CFG revisó 13 variantes PE prioritarias y conservó 92 ventanas modeladas. Hay 5 ventanas SSA de los componentes16-bit DISPLAY/VGA.DRV y KERNEL; sus descriptores/alias y costes reales no se presuponen.

SSA reconstruye los256 bits de los ocho GPR, los flags y el resultado EDX:EAX de64 bits. La búsqueda combina enumeración por haz, programación dinámica de coeficientes, cadenas de suma/resta, factorización, desplazamientos, extensiones y ModR/M/SIB. Z3 verifica las alternativas; las muestras numéricas solo guían y filtran.

## Presupuestos, precondiciones y caché

Hay presupuestos explícitos por ventana, familia y módulo en [real-catalog.json](<C:/Users/user/Downloads/win2000-386-plan/reports/superopt-v55/real-catalog.json>). Se empieza por3–5, se amplía a6–8 y9–16 y se admiten cuerpos de bloques manejables de hasta32 instrucciones. Se conservan ejemplos de16 y22 instrucciones. No se declara un óptimo global ni una búsqueda exhaustiva fuera de esos límites.
Cada precondición admitida es satisfacible. En esta fase los programas usan entrada arbitraria y prefijos originales comprobados; no se inventa liveness de registros ni rangos de entrada. La normalización/caché incluye los observables, el modo y las precondiciones. UNKNOWN/timeout nunca se acepta.

## Verificación y regresiones

Pasaron 1,216 comparaciones independientes del modelo; 2,496 comparaciones de alternativas emitidas y 1,896 comprobaciones del filtro concreto. Otras 192 verifican CL cuando sus cinco bits efectivos quedan demostrados por código, sin exigir innecesariamente cero en los bits superiores.
Hay 107 testigos SAT únicos conservados y reproducidos; 0 consultas UNKNOWN permanecen rechazadas. Se incluyen pérdidas de la mitad alta de MUL, registros parciales, signo/cero y bits de SHLD.
La revisión final volvió a demostrar las 78 parejas emitidas y guardó sus consultas con nombres inmutables. Corrige 11 rutas anteriores cuyo archivo se había sobrescrito en otra ejecución; los informes previos se conservan como historial. [Revalidación de pruebas](<C:/Users/user/Downloads/win2000-386-plan/reports/superopt-v55/proof-revalidation.json>).
Los flags indefinidos se registran; una alternativa no pasa usando sus valores como constantes. Se conserva el observador original de flags o se requiere una prueba específica de liveness. Las transformaciones de memoria, pila o atomics sin modelo/prueba propios siguen bloqueadas.
En el componente MSVCRT, el llamador real sobrescribe AF mediante ADD antes de consumirlo. Z3 demostró que todos los registros y flags posteriores son independientes del AF recibido; la lectura de pila anterior permanece idéntica. [Prueba específica del llamador](<C:/Users/user/Downloads/win2000-386-plan/reports/superopt-v55/component-flag-liveness.json>).

## Costes completos y frente de Pareto

Se midieron 60 pares/programas de laboratorio y 50 frentes por familia/CPU, con16 muestras y4.000 ejecuciones por muestra. Se comprobaron tanto EAX como EDX. El contador y el temporizador son independientes de los registros modificados.
Son medidas del intérprete de86Box con PIT. Los ciclos base del manual son otra fuente; no se suman como sustituto de medir el bloque completo. No son tiempos de hardware físico ni una mejora global de Windows. Los totales contienen preparación común; las diferencias y los frentes usan los pares correspondientes.

| Familia | Bytes original→alternativa | Am386 | DX2 | DX4 | Am5x86-133 | Am5x86-160 |
|---|---:|---:|---:|---:|---:|---:|
| three-LEA | 11→5 | 4.00 | 2.00 | 2.00 | 2.01 | 1.99 |
| IMUL45 | 5→8 | 16.00 | 17.99 | 18.00 | 17.99 | 18.00 |
| IMUL135 | 8→11 | 19.00 | 22.00 | 21.98 | 21.99 | 21.99 |
| IMUL-negative15 | 5→10 | 14.00 | 17.01 | 17.00 | 16.99 | 17.00 |
| MUL32-full64 | 9→14 | 14.00 | 16.00 | 16.00 | 16.01 | 15.99 |
| MUL16-full32 | 9→16 | 10.00 | 12.00 | 11.98 | 12.00 | 12.00 |
| MUL8-full16 | 6→11 | 4.01 | 4.99 | 5.00 | 5.01 | 5.00 |
| no-LEA-boolean | 13→5 | 5.00 | 0.99 | 1.01 | 0.99 | 1.01 |
| chain16 | 38→5 | 28.00 | 14.00 | 14.01 | 14.00 | 14.00 |
| whole-block22 | 64→5 | 40.00 | 20.00 | 20.01 | 20.00 | 20.01 |

Los números positivos son ciclos emulados ahorrados. Si existen varias codificaciones, la tabla muestra el mayor ahorro medido; las coordenadas exactas de ciclos/bytes de cada alternativa están en [pareto.csv](<C:/Users/user/Downloads/win2000-386-plan/reports/superopt-v55/pareto.csv>). Se mantienen la opción rápida y la compacta cuando difieren. No se selecciona una ganancia dentro de la resolución del PIT.
El perfil Am5x86-160 está configurado como40×4 y su control de frecuencia pasó en el modelo. No se ha certificado un procesador físico a160MHz. Su componente concreto MSVCRT conserva el original mientras no tenga su medición específica.

## Código real, memoria y espacio certificado

Las ventanas reales conservan hash, RVA, SSA, entradas conocidas, referencias/relocaciones y bloqueos pendientes. No se aprueba un sitio por su presencia en .text ni por una coincidencia lineal. No hay perfiles de frecuencia de ejecución dentro de Windows; la priorización gráfica y de multiplicaciones es estática.
El componente MSVCRT54 aislado reduce49 instrucciones propias a47, remapea los saltos y libera cuatro bytes tras RET sin crecimiento, NOP o saltos añadidos. Pasó65.536 palabras de control en dos bases y compara la referencia original, la estricta y la compactada con todos los GPR/flags/pila al retorno. Es la variante exacta de WIN9XUPG; no se generaliza a los otros MSVCRT del sistema.
Solo esos cuatro bytes están certificados como disponibles. No se han reutilizado, eliminado trampolines, reducido el tamaño del archivo ni reducido reservas de memoria. Los ahorros de ventanas sintéticas no son huecos asignables. [El mapa y los rechazos de BSWAP/XADD/CMPXCHG/CX8/INVLPG](<C:/Users/user/Downloads/win2000-386-plan/reports/superopt-v55/occupancy-and-reuse.json>) conserva ABI, privilegios y atomicidad como condiciones obligatorias.

## Excepciones y depuración sobre el código nuevo

La referencia estricta conserva sus criterios. En máximo rendimiento se aceptan fronteras y trazas internas diferentes; sigue siendo obligatoria la recuperación funcional.
Las ROM completas compararon el retorno tras TF, fallo repetido de búsqueda de instrucciones, fallo del bloque lejano, lectura del argumento de16 bits y RET de32 bits entre páginas en las cuatro CPU. Hubo un contraste independiente con QEMU486 de fallos, puntos de ejecución y RF/TF/DR6/DR7; sus scripts y artefactos se retiraron por petición del usuario. Es un resultado histórico, no una prueba nueva ni una dependencia operativa. No se exige identidad de la antigua traza TF/#DB.
El motor Unicorn falló al reparar permisos de ejecución/datos incluso con la referencia original. Esas ejecuciones se descartaron como evidencia de fallos; la validación de recuperación usa los manejadores reales de las ROM. No se convierte una discrepancia del motor en PASS.

## Concurrencia, COW, ABI y aislamiento

Las alternativas aritméticas verificadas trabajan solo en registros; no añaden acceso a memoria, atomics ni cambios de pila. La rutina MSVCRT mantiene la lectura original de argumento y RET, sin escrituras compartidas. Esto no certifica pruebas SMP de atomics que no se han transformado.
Las sustituciones XADD/CMPXCHG y el intercambio rechazado por permisos/COW continúan bloqueados por sus propios requisitos. La nueva política de depuración no los exonera. El código Ring3 no se reutiliza como destino privilegiado de Ring0.

## Instalación, arranque, escritorio, aplicaciones y estabilidad

No se ha acreditado instalación, escritorio, estabilidad prolongada ni rendimiento global en386/486. Las pruebas anteriores de WINNT.1 no alcanzaron su sonda. La copia alternativa WINNT.0 tampoco sirve como base: NTLDR indica que SYSTEM falta o está corrupto, incluso restaurando exactamente SYSTEM y WINLOGON del origen. El componente no se había cargado.
[Resumen histórico del control de arranque retirado](<C:/Users/user/Downloads/win2000-386-plan/documentation/maintenance-20261203/retired-validation-summary.json>); [estado de promoción](<C:/Users/user/Downloads/win2000-386-plan/reports/superopt-v55/release-gate.json>). Por la instrucción posterior de limpieza se conserva solo la ISO v43 y el disco más reciente de 86Box; las ISO anteriores se reconstruyen mediante el paquete de recuperación verificado. La SHA-256 de la ISO activa se volvió a comprobar: `b7b54cff46ba4a757c3f65923e67b9084da9a66931fd0697750c20883269493e`.

## Artefactos reutilizables

- [Catálogo completo JSON](<C:/Users/user/Downloads/win2000-386-plan/reports/superopt-v55/catalog-final.json>)
- [Catálogo CSV](<C:/Users/user/Downloads/win2000-386-plan/reports/superopt-v55/catalog.csv>)
- [Frentes de Pareto CSV](<C:/Users/user/Downloads/win2000-386-plan/reports/superopt-v55/pareto.csv>)
- [Inventario de módulos CSV](<C:/Users/user/Downloads/win2000-386-plan/reports/superopt-v55/module-inventory.csv>)
- [Perfiles de laboratorio](<C:/Users/user/Downloads/win2000-386-plan/reports/superopt-v55/profiles.json>)
- [Regresiones y consultas](<C:/Users/user/Downloads/win2000-386-plan/reports/superopt-v55/counterexample-regressions.json>)

## Evidencia anterior conservada

Las auditorías separadas de0x66, 0x67, LEA16/LEA32 y LEA→MOV siguen disponibles en [operand-prefix-v48](<C:/Users/user/Downloads/win2000-386-plan/reports/operand-prefix-v48/inventory.json>), [address-prefix-v49](<C:/Users/user/Downloads/win2000-386-plan/reports/address-prefix-v49/inventory.json>), [LEA16](<C:/Users/user/Downloads/win2000-386-plan/reports/lea16-address-v50/templates.json>), [LEA32](<C:/Users/user/Downloads/win2000-386-plan/reports/lea32-address-v51/templates.json>) y [LEA→MOV](<C:/Users/user/Downloads/win2000-386-plan/reports/lea-mov-v52/sites.json>). No se generaliza la equivalencia modular de LEA a accesos de memoria.

Las tablas Intel80386 consultadas separan [LEA](https://pdos.csail.mit.edu/6.828/2018/readings/i386/LEA.htm) y [MOV](https://pdos.csail.mit.edu/6.828/2018/readings/i386/MOV.htm), y describen [MUL](https://pdos.csail.mit.edu/6.828/2018/readings/i386/MUL.htm), [IMUL](https://pdos.csail.mit.edu/6.828/2018/readings/i386/IMUL.htm), [SHLD](https://pdos.csail.mit.edu/6.828/2018/readings/i386/SHLD.htm) y [SHRD](https://pdos.csail.mit.edu/6.828/2018/readings/i386/SHRD.htm). Son especificación/costes de manual, no mediciones físicas de las cinco CPU.
