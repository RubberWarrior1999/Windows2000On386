# Windows 2000 v60: instrucciones nativas y RAS

Estado: investigación y modelos condicionados. No se ha instalado RAS ni alterado el manejador general #UD. Strict, ISO y checkpoints protegidos permanecen como referencias. El código nuevo está en `prove_native_ras_research_v60.py`; las consultas SMT2 y sus contraejemplos se conservan en `native-RAS`.

Ampliación posterior: [finalización hacia delante, precedentes ARM y LEA de 32 bits](FORWARD-ROLL-ES.md). Distingue la publicación lógica bajo un protocolo cooperante de la publicación indivisible de ocho bytes ante observadores arbitrarios. No acredita equivalencia con CMPXCHG8B ni reutiliza estimaciones externas de ciclos.

## Referencia histórica y alcance de la adaptación

NetBSD describe el registro de secuencias por proceso y el reinicio de su contador de programa durante el cambio de contexto. Su implementación i386 llama `ras_lookup` desde `cpu_switchto` y ajusta el EIP del trapframe. El código de traps contempla además las trampas de depuración dentro del rango. Fuentes primarias: [manual ras(9)](https://man.netbsd.org/NetBSD-5.1/ras.9), [kern_ras.c](https://raw.githubusercontent.com/NetBSD/src/trunk/sys/kern/kern_ras.c), [locore.S i386](https://raw.githubusercontent.com/NetBSD/src/trunk/sys/arch/i386/i386/locore.S), [trap.c i386](https://raw.githubusercontent.com/NetBSD/src/trunk/sys/arch/i386/i386/trap.c). Se consultó el código publicado; no se atribuyen sus garantías a Windows 2000 ni se importa su política de depuración.

La propuesta para Windows siguiente es un diseño por comprobar sobre el kernel exacto. Requiere un contrato conjunto del planificador, interrupciones, tratamiento de fallos, entrega de APC y excepciones y restauración de contextos. Cambiar solamente SwapContext no acredita esos caminos.

## Piloto admisible

Priorizar una operación ordinaria de 32 bits sobre una dirección estable, alineada y contenida en una página, con lecturas y cálculos privados y una única escritura final. El inicio recarga todos los temporales que pueden quedar obsoletos. El retorno posterior a la escritura debe quedar fuera del intervalo reiniciable. El punto de linealización propuesto es esa escritura, sujeto a las garantías reales del acceso y al cierre de todos los actores.

El primer modelo explora dos hilos monoprocesador con incrementos 1 y 2 y un límite de diez pasos. Las 24 ejecuciones terminadas con reinicio de cada cálculo suspendido alcanzan el resultado serial. Sin reinicio aparece una actualización perdida. No se prueba progreso ilimitado, equidad, modelo de memoria de dispositivos ni cobertura de las rutas de Windows. Los valores iniciales del explorador son concretos; las consultas de vectores de bits conservan por separado contraejemplos de desbordamiento modular y entradas arbitrarias. Esta exploración acotada no certifica concurrencia real.

Se conservan contraejemplos de reinicio con un operando de entrada destruido, repetición después del commit y reanudación de una escritura calculada antes de que otro hilo modifique el destino durante un fallo de página. Reiniciar EIP no restaura registros ni memoria automáticamente. Dos escrituras de 32 bits permiten observar un valor de 64 bits compuesto de mitades de momentos diferentes. El manejador CMPXCHG8B general sigue siendo necesario.

`ABA-version-loss.json` y su consulta SMT2 conservan un contraejemplo adicional: el puntero vuelve al valor anterior con una versión distinta. El CAS de puntero solo acepta el valor, mientras la comparación completa rechaza la versión. Esto no declara incorrecto todo CAS susceptible de ABA; rechaza quitar la versión de un algoritmo que depende de ella.

## Obligaciones de Windows

1. Registrar intervalos por proceso, imagen exacta, generación de carga y base efectiva después de reubicación. Validar límites, permisos ejecutables, entradas interiores, solapamientos y vida de las secciones. Descargar o cambiar el código invalida el registro; ningún rango de usuario autoriza un salto Ring 0.
2. Identificar en el kernel exacto todos los caminos de suspensión y retorno a usuario: cambio de hilo, interrupciones con planificación, fallos de página que bloquean, APC, excepciones, callbacks de usuario, continuación y modificación remota de contexto. El EIP conservado para una excepción no puede reinterpretarse sin conservar la dirección, acceso y estado necesarios para su recuperación.
3. Antes de un handler/APC/debugger que pueda observar temporales o escribir el mismo dato, restaurar un estado de entrada demostrado o utilizar una ruta general. El contrato experimental admite fronteras diferentes, pero la depuración del código modificado debe seguir funcionando. No ocultar trampas de depuración como sustitución de esa prueba.
4. En un fallo antes del commit, permisos y COW conservan su tratamiento nativo; si otro actor puede ejecutar, el cálculo debe invalidarse antes de reutilizarlo. Si se entrega una excepción, preservar sus datos y registros observables. Un fallo permanente no se convierte en un bucle de reinicios sin salida.
5. Cerrar actores externos: otro proceso con memoria compartida, escritores del núcleo, NMI, DMA, MMIO y dispositivos. Un protocolo de exclusión monoprocesador no protege automáticamente contra ellos. Una escritura que cruce páginas o dependa de segmentación distinta exige otro contrato.
6. Para spinlocks de usuario, demostrar que todos los accesos pertinentes siguen el mismo protocolo y que el propietario podrá ejecutarse. Esperar activamente con prioridad superior al propietario puede impedir su avance en una sola CPU. COW puede separar las copias y destruir el supuesto de memoria compartida.

## Sustituciones nativas

XADD de memoria puede conducir a LOCK ADD si el valor antiguo devuelto en el registro está muerto. Se conservan los flags ADD definidos; no se infiere vivacidad a partir de una sola instrucción. Los bucles CMPXCHG que calculan ADD, SUB, INC, DEC, AND, OR o XOR pueden tener el mismo cambio de memoria que una operación nativa, pero exigen comprobar resultados, flags de salida, todas las entradas y efectos de intentos fallidos. INC/DEC conservan CF, mientras ADD/SUB lo redefinen. XCHG no redefine flags y escribe incondicionalmente: no reemplaza un CAS condicional general.

BTS/BTR/BTC devuelven un bit antiguo en CF. Un CAS de una palabra con predicados adicionales no se reduce a una operación de bit sin demostrar el invariante y el protocolo de concurrencia. La regresión histórica de NTDLL conserva el caso en que otro actor pone la palabra a cero entre la comprobación y BTS; la sustitución ingenua escribe 2 y reporta éxito. Un índice de bit en registro puede seleccionar otra palabra: se debe comparar la dirección efectiva, no solo el número de bit módulo 32.

Una especialización de CMPXCHG8B con mitad superior constante necesita demostrar el invariante bajo todos los escritores, la equivalencia de comparación y resultados, y los accesos y excepciones de ambos dwords. Omitir el acceso alto puede cambiar permisos o fallos. No se ha aprobado esa reducción ni una operación de 64 bits por RAS.

## Medición pendiente y nueva ROM

`perf_native_ring0_pit_v60.py` prepara seis pares de secuencias con contratos explícitos y memoria residente. Incluye contexto XCHG, eliminación del CMP con redefinición posterior, ADD/INC, SUB/DEC, OR/BTS y control idéntico. Son medidas Ring 0 de fragmentos. Los costes del manejador #UD, auxiliares completos en Ring 3 y Ring 0, RAS y sobrecarga del planificador requieren ensayos separados. No se extrapolan de una ROM aislada ni de cifras externas. Las 158 pruebas CPL3 históricas de v33 son emulación funcional, no ciclos nuevos de v60 ni certificación de un 386 físico.
