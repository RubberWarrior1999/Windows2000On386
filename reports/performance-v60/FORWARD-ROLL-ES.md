# v60: finalización hacia delante y LEA en RAS

Conclusión: la finalización hacia delante merece un contrato experimental propio, pero no se ha demostrado una publicación indivisible de un objeto arbitrario de 64 bits en el 386 ante todos los observadores solicitados. Completar una escritura después de que alguien haya leído el estado partido no puede borrar esa observación. Se priorizan las instrucciones atómicas nativas y se conserva el manejador general.

## Precedentes históricos y diferencias arquitectónicas

El [manual de NetBSD RAS](https://man.netbsd.org/ras.9) describe reiniciar el contador de programa al comienzo de un intervalo registrado cuando se detecta preempción; también advierte sobre depuración. Su [kern_ras.c](https://raw.githubusercontent.com/NetBSD/src/trunk/sys/kern/kern_ras.c) devuelve la dirección inicial del rango. Es un precedente de reinicio hacia atrás, no una demostración de finalización hacia delante con escrituras parciales visibles.

La [ABI Linux ARM kuser](https://docs.kernel.org/6.12/arch/arm/kernel_user_helpers.html) documenta cmpxchg64 y sitúa su disponibilidad en la versión de helpers 5, desde Linux 3.1. Define éxito y flags propios de ARM; no promete la ABI ni los contextos de CMPXCHG8B de x86. La implementación puede cambiar según CPU y SMP; aquí se examinó el código de Linux v6.12, sin afirmar que se haya inspeccionado el código original de 3.1.

En [entry-armv.S v6.12](https://raw.githubusercontent.com/torvalds/linux/v6.12/arch/arm/kernel/entry-armv.S), la ruta con soporte exclusivo utiliza LDREXD/STREXD. Otra ruta, condicionada a UP y MMU, compara dos registros y almacena mediante STMIA. Su fixup devuelve el PC al comienzo; las entradas de IRQ, aborto de datos y FIQ de usuario lo comprueban. Por tanto, este código combina instrucciones, excepciones y configuración ARM específicas. No muestra que STMIA sea una transacción universal frente a DMA ni permite trasladar el mismo argumento a dos MOV de x86. Tampoco implementa el forward-roll propuesto aquí.

El [manual Intel 80386, §11.2](https://www.read.seas.harvard.edu/~kohler/class/04f-aos/ref/i386/s11_02.htm) documenta LOCK en operaciones de memoria concretas y el bloqueo implícito de XCHG de memoria. La anchura de XCHG llega al dword; LOCK no convierte una pareja arbitraria de MOV en una operación única. Esa es la base de la prioridad de sustituciones nativas, sin importar costes de otras arquitecturas.

## Contrato conceptual de finalización hacia delante

Dividir la secuencia en preparación, primera publicación visible, finalización y salida. Antes de la primera escritura puede ser posible reiniciar si no quedan efectos visibles y se reconstruyen los temporales. Después de ella, un mecanismo forward-roll intentaría completar el resultado pendiente antes de permitir una observación incompatible. No basta avanzar EIP hasta el final: hay que ejecutar o reproducir los efectos faltantes y construir los registros, flags y estado de retorno correctos.

La operación debe tener un descriptor fiable de fase, dirección, valor pendiente, generación de imagen y mapa de registros por frontera de instrucción. Debe resistir cambios de contexto, reentrada y excepciones dentro del propio completador. El EIP guardado por sí solo no demuestra que el rango siga conteniendo la misma imagen, ni que la primera escritura haya sucedido. Las tablas deben corresponder a código exacto y bases reubicadas, con entradas interiores y ciclo de vida de carga cerrados. Un rango o descriptor proporcionado por usuario nunca autoriza al kernel a escribir sin comprobar el acceso original.

El supuesto decisivo es **finalizar antes de todo observador del contrato**, no simplemente antes de volver al mismo hilo. Cambiar SwapContext deja sin cerrar observadores que ejecuten en una interrupción o excepción anterior a él. Finalizar al reanudar el hilo también llega tarde si otro hilo ya leyó el dato.

## Publicación de 64 bits en el 386

Ejemplo permanente: objeto inicial `(bajo=1, alto=2)`, nuevo `(3,4)`. Tras escribir solamente el dword bajo, un observador que lea bajo y alto antes de la finalización obtiene `(3,2)`. Que luego el mecanismo termine en `(3,4)` no hace indivisible la publicación previa. El contraejemplo no requiere atribuir una lectura atómica de 64 bits al lector: bastan las dos lecturas dentro de ese intervalo.

| Condición u observador | Obligación antes de aceptar forward-roll |
|---|---|
| Cambio de contexto UP | Completar antes de cualquier hilo o proceso lector pertinente; excluir reentrada y preservar entradas/retornos. |
| Fallo en el segundo dword | Evitar exposición parcial mientras se resuelve, o demostrar previamente que el commit no puede fallar. Saltar el fallo pierde la escritura. |
| Permisos, residencia y COW | Mantener comprobaciones y estabilidad de ambos accesos. Un sondeo previo no evita una invalidación posterior; no equivale a pinning ni a fijar la identidad de la página. |
| Límite de página/segmento | Cerrar ambos mapas, permisos y recuperación; el caso de una sola página no certifica el caso cruzado. |
| Excepción/APC/callback | Entregar un contexto semánticamente correcto, sin permitir una lectura o escritura incompatible del estado partido. |
| Depuración y watchpoints | Definir y validar los contextos del código modificado; no ocultar el problema desactivando globalmente la depuración. |
| IRQ/NMI y lectores del núcleo | Situar la finalización antes de su acceso o excluirlos mediante un contrato demostrado. CLI no cubre todos esos actores. |
| DMA/MMIO y observadores externos | La planificación no los controla. Una observación parcial anterior al hook invalida la garantía universal. |

La condición «el commit no puede fallar» exige conservar permisos, COW, identidad y vida del mapeo durante toda la operación, no desactivar esas comprobaciones. Si tras la primera escritura aparece un fallo permanente o se retira el permiso, completar privilegiadamente puede violar el contrato; dejar el dato partido tampoco reproduce un CAS indivisible. Hay que resolver ese caso antes de admitir el candidato. No se utiliza esta hipótesis para eliminar MDL ni otras protecciones existentes.

**Resultado conceptual:** para lectores CPU cooperantes, UP, memoria ordinaria y un intervalo de commit demostrado sin fallos, un protocolo que excluya todas sus observaciones hasta terminar puede ofrecer publicación lógica de 64 bits dentro de ese dominio. La igualdad después de ambas escrituras es una obligación algebraica pequeña; no demuestra esa exclusión. No se ha implementado ni certificado tal protocolo en Windows 2000. Para memoria arbitraria con lectores no cooperantes o externos no se obtiene la garantía requerida mediante dos stores y reparación posterior.

Otra línea posible es construir un objeto inmutable de 64 bits y publicar un puntero de 32 bits mediante una operación atómica nativa. Todos los lectores deben adquirir el puntero y leer esa versión, con vida útil, reclamación y ABA resueltos. Esto cambia la representación y el protocolo; no sustituye transparentemente CMPXCHG8B sobre sus ocho bytes originales. Un seqlock o un lock compartido también necesita lectores cooperantes y no vuelve invisible el estado físico partido.

## Contraejemplos y comprobaciones conservados

`forward-roll-r2/result.json` registra cuatro consultas Z3 y cinco escenarios de observación: cambio de contexto ordinario, finalización cooperante previa, observador externo previo al hook, fallo de la segunda mitad y APC/depurador anterior a completar. El caso cooperante supone explícitamente la exclusión y que la segunda escritura termina; no la prueba sobre el SO.

Se conserva una consulta satisfacible donde los registros esperados alto y bajo son iguales, y también pueden ser iguales los registros del valor nuevo, pero la mitad alta en memoria es distinta. El CAS completo falla y una reducción basada en la mitad baja escribe. Igualdad de registros no es un invariante de memoria. La regresión ABA anterior se conserva y se añade la pérdida de versión al comparar solo el puntero. Permanecen igualmente los contraejemplos de stores partidos, reinicio después del commit y temporales destruidos de la investigación previa.

La carpeta `forward-roll` conserva la primera revisión, con inmediatos de anchura fija y cálculos redundantes. `forward-roll-r2` usa inmediatos cortos cuando corresponden y omite ADD 0/SHL 0; es la revisión válida para comparar los tamaños sintéticos. Ninguna carpeta contiene certificados de sitios reales.

## LEA en RAS de 32 bits

El generador construye dieciséis alternativas para escalas SIB 1, 2, 4 y 8 y desplazamientos −128, 0, 127 y 4096. Decodifica las secuencias originales y alternativas y modela cada instrucción. Z3 demuestra igualdad de los ocho GPR completos para todas las entradas de 32 bits, incluidos truncamiento modular y desbordamiento. Para cada plantilla conserva además un contraejemplo si se observan las banderas aritméticas antes de redefinirlas. Son plantillas sintéticas, no nuevas coincidencias del corpus.

Un cálculo `MOV EDX,ECX; SHL EDX,2; ADD EDX,EAX` puede expresarse como `LEA EDX,[EAX+ECX*4]` cuando la salida y el temporal están disponibles y las seis banderas aritméticas no tienen uso observable. El cálculo LEA no accede a memoria; las lecturas y el único store de una RAS siguen necesitando su propio contrato. Si un handler, un APC o el depurador observan flags durante un fallo o suspensión, la vivacidad normal del bloque por sí sola no basta.

En una secuencia de suma de memoria con retorno del valor antiguo, EAX podría conservar el dato leído, ECX el sumando, EDX el cálculo nuevo y EDI la dirección. Antes de reiniciar, EAX y EDX deben recargarse o reconstruirse; no se puede perder ECX ni EDI. Alias de temporales, escrituras parciales, entradas interiores y recuperación se demuestran para cada sitio. LEA conserva los flags de entrada, mientras ADD/SHL producen otros: esa diferencia se admite solo por un contrato demostrado, no por preferencia del generador.

Las dieciséis plantillas r2 ahorran entre uno y seis bytes respecto de sus secuencias comparadas. Esto no certifica espacio libre, óptimo global de codificación ni rentabilidad por CPU. Primero se buscan XCHG o LOCK RMW nativos equivalentes; después se evalúan auxiliares o RAS cuando el contrato y el coste total lo justifiquen.

## Medición y conservación

No se midieron ciclos nuevos de RAS ni forward-roll en esta continuación. Las cifras externas 35, 40 y 45 quedan excluidas de los resultados. El próximo PIT debe separar Ring 3/Ring 0, manejador #UD, sustitución nativa, auxiliar, RAS de reinicio, forward-roll y coste del chequeo de rangos cuando no hay ninguna RAS activa. Debe incluir commit, fallos/recuperación, desvíos, registro de rangos y sobrecarga del planificador por separado; las medidas aisladas de LEA no sustituyen ese total.

Las consultas quedan guardadas como SMT2 con hash. Cinco pruebas de regresión, incluida la repetición de las 36 consultas del generador, comprueban las obligaciones algebraicas y los contraejemplos. No hay parche nuevo, nuevas direcciones de integración, coste experimental de RAS, espacio certificado ni bytes reutilizados. El manejador general, Strict, ISO vigente y checkpoints protegidos se conservan. El paquete `forward-roll-supplement.zip` contiene esta ampliación y referencia por hash el archivo v60 anterior sin sobrescribirlo.
