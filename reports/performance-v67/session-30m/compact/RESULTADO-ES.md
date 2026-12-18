# WIN32K de Windows 2000 · una sustitución local para tres BSWAP

**Veredicto experimental.** El bucle y su cola caben en los 49 bytes originales con instrucciones de 386 si DF vale cero al procesar parejas. Falta demostrar esa condición en todas las entradas reales y comprobar los observadores de excepciones. Con DF igual a uno, el programa compacto lee otra dirección. Se conserva el original. No se ha escrito en el disco, la RAM archivada ni el PE.

## Alcance y procedencia

La ventana comprende los RVA 0x361EC a 0x3621C, ambos incluidos, de WIN32K.SYS. La instrucción inmediatamente anterior es SHR ECX,1. El SHA-256 del archivo obtenido en lectura del disco protegido v66 es 414cc2568ba7f11fa58490060c947477f44d6218e6c52e01deea1bbe8a364a92. Coincide byte a byte con la copia activa de v62. La lista de módulos del punto 3 de run21 sitúa WIN32K en 0xA0000000. Los 113 bytes desde 0x361BA hasta RET 0xC coinciden en la imagen y en la captura, con CR3 0x016FF000. Se verificaron los hashes del checkpoint y de la RAM descomprimida.

El perfil histórico v63 registra 690 entregas #UD en 0x361F3 y 690 en 0x361F5, cada una distribuida en cinco filas con cinco CR3. No hay filas en la cola 0x36216. La ausencia de una fila no excluye que se use la cola. Estos conteos no certifican operaciones finalizadas ni una frecuencia bajo v67.

El barrido de saltos relativos y las referencias HIGHLOW y exportaciones no identificó entradas externas directas en la ventana. Las coincidencias en 0x361AD, 0x361E5, 0x361E8 y 0x3620A caen dentro de otras instrucciones en la decodificación contigua. No se excluyen todas las referencias indirectas, entradas externas, formas prefijadas o referencias de depuración.

Hay cuatro CALL directos a 0x361BA. El análisis de caminos normales desde prólogos propuestos obtiene los siguientes resultados. Los límites de función son hipótesis. Una salida fuera del intervalo puede volver por una arista desconocida.

| CALL | Nodos que pueden conducir al CALL | Llamadas intermedias distintas por posición | Salidas sin resolver |
|---|---:|---:|---:|
| 0xE7036 | 50 | 2 | 0 |
| 0x10591E | 285 | 7 | 0 |
| 0x1062F4 | 471 | 19 | 7 |
| 0x106F10 | 505 | 21 | 3 |

No aparecen STD, CLD, POPF, IRET ni INT en la selección de nodos de estos caminos. La ausencia de STD no establece DF=0. Sigue haciendo falta acreditar el estado a la entrada y la conservación por los retornos intermedios.

## Ocupación del bloque

| Alternativa | Bytes | Diferencia frente a la fuente | Ahorro frente a expansión directa | Condición |
|---|---:|---:|---:|---|
| Original | 49 | 0 | — | BSWAP nativo o manejo de #UD |
| Expansión directa | 64 | +15 | 0 | Sustituir tres BSWAP de dos bytes por secuencias de siete |
| Compacta | 49 | 0 | 15 | DF=0 para las parejas |
| Direcciones explícitas | 53 | +4 | 11 | Sin dependencia de DF, falta espacio contiguo |

Se realizaron 3.110 expansiones válidas en una gramática local de 17 operaciones sobre bytes de un registro. De 468 estados, la transformación de bytes de menor a mayor peso [a,b,c,d] → [c,b,a,0] tiene un mínimo de diez bytes dentro de esa gramática. Una implementación usa XCHG AL,AH, ROL EAX,16, XCHG AL,AH y SHR EAX,8. La búsqueda omite flags y no establece un mínimo global de x86. La prueba del bloque sí contempla los flags definidos de salida.

En los 49 bytes, el salto inicial mantiene dos bytes. La parte de las parejas crece de 29 a 36 y la cola se reduce de 18 a 11. LODSD, XCHG EAX,EDX y LODSD conservan las dos lecturas DWORD en orden si DF=0. Se transforma primero el segundo valor, se intercambian los registros y se reutiliza la conversión de EAX para la última unidad impar. JECXZ distingue ese caso. LOOP conserva el descenso de ECX. Al llegar a la prueba de cola, ECX vale cero. INC ECX y AND ECX,[EBP+0x10] permiten releer el DWORD entero. DEC ECX devuelve el registro a cero en el caso impar.

El bloque de 53 bytes conserva direccionamiento explícito incluso con DF=1. Los cuatro bytes posteriores al bloque real están ocupados por MOV ECX,EBX y el principio del CALL. El ensayo de 53 bytes se hizo íntegramente en memoria aislada. **Cero bytes libres certificados, cero bytes reutilizados en la imagen, cero reducción de archivo o páginas y cero trampolines retirados.** La imagen activa contiene los BSWAP. La posible ventaja provendría de evitar dos entregas #UD por pareja y una por cola ejecutada si se siguen esas rutas. El candidato añade instrucciones y bifurcaciones. Este ensayo desconoce el ahorro de ciclos y el rendimiento global.

## Demostración y experimentos

- En la versión de 49 bytes, Z3 dio 8 UNSAT para las discrepancias locales y el descenso del contador, 6 SAT que confirman caminos factibles y 5 SAT de control. La de 53 añade 3 UNSAT. Total de ambas líneas, 11 UNSAT y 11 SAT en 22 consultas con límite de 750 ms por consulta. Se guardan las consultas SMT2 por contenido.
- Las secciones de entrada, pareja y cola se comparan por separado. Las lecturas pueden devolver un DWORD arbitrario compartido por ambas trazas en el mismo evento. Se exige igualdad del tipo, ancho, dirección, orden y valor de cada evento. La salida de cada pareja conserva los ocho registros y disminuye ECX sin desbordar en la rama de continuación. ZF puede diferir en el corte interno y su valor previo está muerto. Las salidas comparan los flags aritméticos definidos. AF no está definido tras TEST, AND o SHR. OF tampoco está definido tras SHR por ocho. Los flags de control quedan sin instrucciones que los modifiquen. Se asume código inmutable y reinicio sin intervención que cambie el contexto.
- Unicorn y un oráculo independiente de bytes compararon el original y el candidato de 49 bytes en 480 casos. Se cotejaron 23.482 eventos por versión, la memoria final, los ocho registros y los flags definidos. Las doce distribuciones incluyen solapamientos, accesos no alineados, cruces de página y alias con el argumento. En 17 de los 40 casos donde el destino coincide con el argumento cambió la paridad final. Eliminar esa lectura no es válido en este modelo.
- Se provocaron diez escenarios de acceso protegido alineado en cada versión. Tras devolver acceso a la página de laboratorio y reanudar en el EIP de la instrucción afectada, las veinte ejecuciones coincidieron con el estado final esperado. En la segunda lectura ESI ya avanza cuatro bytes en la versión compacta y en las escrituras adelanta ocho. Los observadores de un fallo pueden distinguir los contextos. Tampoco se probó recuperación de escrituras divididas entre páginas.
- La versión de 53 bytes pasó otras 96 comparaciones, 48 por valor de DF, en el banco aislado. Las pruebas utilizan la semántica x86 de Unicorn. No ejecutan la ruta real de excepción del 386, no miden PIT y no demuestran depuración, COW, concurrencia ni seguridad de una integración en Windows.

## Controles y limitaciones

Con DF=1 y ESI inicial 0x201200, la fuente leyó el segundo DWORD en 0x201204 y la versión compacta en 0x2011FC. La memoria de salida difirió. También hay testigos para ZF intermedio distinto, entrada directa a la cola con ECX no nulo y pérdida de un intercambio de bytes. El quinto testigo sitúa [EBP+16] al final de página. Una lectura de byte omitiría la segunda página que un DWORD debe consultar. Se ha conservado la lectura de 32 bits.

Dos comprobaciones preliminares del instrumental se rechazaron. La primera contaba también expansiones que ya no cabían en diez bytes y rebasó el contador al comprobarlo al final. Se filtran las imposibles antes de expandir y se exige el límite de 6.000 antes de cada paso. La segunda detectó que 0x10670F no era prólogo. Se descartó el resultado negativo de la búsqueda de dos KiB y se fijó 0x106700 tras comprobar los tres bytes iniciales y la alineación hasta el CALL. Se conservan ambos motivos. Ningún resultado fallido se usó como prueba.

## Reproducción y prioridades

Con las dependencias locales del proyecto, ejecutar `python -B reports/performance-v67/session-30m/compact/verify.py` desde la raíz. Cada reproducción crea un subdirectorio nuevo. La rama no necesita arrancar una máquina ni reconstruir discos. Los ficheros binding.json, callers.json, smt.json, alternative.json, differential.json, differential.csv, byte-search.json, catalog.json, catalog.csv, status.json y smt/ contienen el detalle. SHA256SUMS.txt identifica la entrega.

1. Cerrar las entradas y el estado DF con resúmenes de llamadas y observaciones sobre ejecución legítima. Si aparece un caso real con DF=1, conservar el original y considerar únicamente alternativas sin ese supuesto.
2. Estudiar los observadores de excepción y depuración en un banco reversible, incluidas escrituras que cruzan página y reanudación con COW. Mantener las garantías de acceso.
3. Medir el consumidor completo y el coste de la excepción frente al candidato en el mismo perfil con controles A/A y B/B. Mantener independiente el perfil 486 con BSWAP nativo.

