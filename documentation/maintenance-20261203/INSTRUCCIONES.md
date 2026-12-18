# Instrucciones y criterios del proyecto

## Alcance vigente

El objetivo es permitir Windows 2000 en 386 y estudiar rendimiento en Am386 DX-40, Intel 486DX2-66, Intel DX4-100 y AMD Am5x86-133/160. La referencia estricta y la línea de máximo rendimiento son independientes. La política detallada está en [optimization_policy_v55.json](../../optimization_policy_v55.json), con la v54 conservada, y [AGENTS.md](../../AGENTS.md). La última petición íntegra de superoptimización está en [REQUEST-v55.txt](../../reports/superopt-v55/REQUEST-v55.txt).

La instrucción posterior de mantenimiento ordena documentar el trabajo, borrar las ISO y discos antiguos, conservar únicamente la ISO más reciente y el disco de prueba más reciente, y eliminar el trabajo de QEMU. Se conserva el último disco usado con 86Box porque el más reciente en términos absolutos pertenecía al trabajo de QEMU retirado. No se ejecutaron invitados ni se abrieron ventanas durante este mantenimiento.

## Referencia estricta

La evaluación estricta exige conservar número, longitud y direcciones de instrucciones cuando formen parte del contrato, registros completos y parciales, EFLAGS y estados observables, entradas y salidas, fallos y depuración paso a paso. Las fusiones que eliminan eventos TF/#DB no se aprueban en esta línea por el solo hecho de igualar el resultado del bloque.

MOVZX v47 conserva las tres instrucciones en el sitio original y sus fronteras, con selección única de CPU. Su ensamblador de ISO exige el PASS de Windows, que no existe. La ISO v43 es una referencia conservada; no equivale a una certificación nueva de todos sus parches históricos.

## Máximo rendimiento

El usuario autorizó expresamente reducir instrucciones, fusionarlas, cambiar fronteras internas, eliminar puntos de depuración intermedios, reorganizar bloques y reutilizar bytes. Los estados intermedios solo pueden cambiar cuando no sean funcionalmente observables. La depuración del código nuevo tiene que funcionar; no se reproduce necesariamente la traza antigua.

Siguen siendo obligatorios:

- Comportamiento funcional, registros/flags vivos, precondiciones justificadas en **todos** los caminos y entradas alcanzables.
- Atomicidad, concurrencia, orden de memoria, permisos, COW, anchura y número de accesos, integridad de datos.
- Recuperación de excepciones y fallos de página, convención de llamada, pila y aislamiento Ring 0/Ring 3.
- Instrucciones disponibles y rutas correctas para cada CPU. Conservar rutas originales superiores cuando corresponda.
- Una mejora reproducible y estabilidad del sistema antes de promover una revisión.

Un rechazo por memoria, atomicidad, COW, excepción, ABI o precondición sin demostrar no se recupera por flexibilizar TF/#DB. El intercambio XCHG genérico rechazado sigue bloqueado.

## Análisis y pruebas

Utilizar Z3 con vectores de bits, SSA, constantes, rangos, bits conocidos, correlaciones, CFG, dominadores y flujo de datos. El modelo debe incluir registros parciales, productos completos y flags definidos/indefinidos. Las precondiciones tienen que ser satisfacibles; UNKNOWN, timeout y operaciones no modeladas se rechazan. Guardar consultas y convertir contraejemplos en regresiones.

Buscar automáticamente mediante enumeración por haz, programación dinámica y generación ModR/M/SIB, además de las simplificaciones simbólicas. Comenzar por 3–5 instrucciones y ampliar a 6–8, 9–16 y bloques manejables. Los límites efectivos están en `BUDGET` de [superopt_ssa_v55.py](../../superopt_ssa_v55.py) y en [real-catalog.json](../../reports/superopt-v55/real-catalog.json): no son una demostración de optimalidad global.

No confundir desensamblado lineal con código. Revisar entradas directas/indirectas, tablas, relocaciones y referencias compartidas. Una constante dependiente del loader no es constante absoluta. Los bytes libres tienen que estar certificados y distinguirse de ahorros teóricos.

LEA no accede a memoria. Su equivalencia modular al truncar a 16 bits no autoriza generalizar a MOV/MOVZX/MOVSX con memoria. Para estos hay que demostrar segmento, dirección lineal, permisos, anchura y excepciones. En LEA32, registros con mitad superior cero no bastan si la suma desborda 16 bits.

## Rendimiento

Medir secuencias completas en ROM privadas con PIT y sin ventanas visibles. Incluir preparación pertinente, dependencias, prefijos, SIB, saltos, selectores, NOP, pila y memoria. Mantener frentes de Pareto por ciclos/bytes y las opciones más rápida y compacta cuando difieran. No elegir diferencias dentro de la resolución del PIT.

Separar manuales, tiempos del modelo de 86Box, hardware físico y rendimiento dentro de Windows. El perfil Am5x86-160 es una configuración experimental del modelo; no certifica hardware físico. No inventar frecuencia de ejecución del código a partir del número de coincidencias.

## Antes de promover

Exigir las pruebas formales y de componente pertinentes, recuperación de fallos, concurrencia si se cambia, instalación, arranque, escritorio, aplicaciones, estabilidad prolongada y comparación estricta/máximo rendimiento bajo configuraciones idénticas. Estos últimos requisitos siguen pendientes. No falsificar ni crear `windows-tests.json` con PASS para saltar la puerta de v47.

La limpieza no modifica estos bloqueos y no cambia una prueba fallida o incompleta por una aprobada.
