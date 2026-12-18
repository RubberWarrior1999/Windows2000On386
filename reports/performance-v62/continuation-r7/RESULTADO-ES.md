# Windows 2000 Performance v62: continuación r7

5 de diciembre de 2026, Caracas. El piloto privado KERNEL32 completó un A/A/B/A funcional con PASS. La medición **no demuestra una mejora reproducible en Windows**. No se instala una DLL del sistema ni se promueve el candidato. Strict, la ISO v43 y el checkpoint funcional Am386 v62 permanecen como referencias independientes.

## Ensayo realizado

Se materializó una copia nueva del CAS del checkpoint elegido por el usuario, SHA-256 `71bd4ea06c53a3ea1a15dc2a3d25f5565853a21fe7e484c7ee5938adee266ba3`, con su configuración y NVR verificadas. Am386 DX-40, intérprete de 86Box 5.2, placa asus386, 32 MiB y disco ISA IDE; sin ISO adjunta. No se reanudó RAM ni se acreditó apagado limpio.

La alternativa conserva ocho bytes en KERNEL32 `a910aad8…`, RVA `36371h`, offset de archivo `35971h`. Sólo se modifica la página SEC_IMAGE/COW del proceso de prueba:

```asm
; 83 E6 03 F7 DE 83 E6 03
AND ESI,3
NEG ESI
AND ESI,3

; F7 DE 81 E6 03 00 00 00
NEG ESI
AND ESI,00000003h
```

Se reprodujo la consulta Z3 `918ce9ec…`: UNSAT para los ocho contenedores de registro completos y las seis banderas en el observador ADD común de RVA `36379h`. No se afirma equivalencia de todas las banderas inmediatamente después del fragmento. Las entradas interiores `36374h` y `36376h`, observadores globales y recuperación asíncrona general siguen abiertos.

El invitado alcanzó Explorer. La captura final se obtuvo a los 450 segundos de observación del harness, después de terminar el lanzador y su hijo, sin STOP. El trabajo posterior del anfitrión, incluida extracción, llevó la duración registrada a 475,42 segundos. El harness congeló el proceso de emulación antes de capturar RAM y después lo cerró; no es un apagado limpio del invitado.

## Funcionalidad, depuración y conteo

Hubo dos casos de calentamiento y cuatro fases: A original, A original, B alternativa y A restaurado. Cada fase ejecutó dos casos instrumentados y ocho casos cronometrados: 32 casos cronometrados y ocho instrumentados, todos con recursos de identificador entero y nombre, longitudes y alineaciones diferentes, y comprobación de su contenido.

Las pasadas instrumentadas observaron dos entradas por cada lote de dos casos. Se contaron dos #BP y dos #DB por fase, sin pasos pendientes ni diferencias indebidas de EAX, ECX, EDX, EBX, ESP, EBP o EDI tras la primera instrucción. Ese conteo pertenece exclusivamente a esos ocho casos: no se extrapola a los casos cronometrados ni a cargas representativas de Windows.

El sitio observado fue VA `7C5A6371h`. Tras la primera instrucción, el EIP fue `7C5A6374h` en A y `7C5A6373h` en B; ESI y las banderas intermedias difieren como permite la política Performance. En esta entrega concreta a SEH, los contextos de #DB registrados tenían TF limpio. El contador no presupone que el kernel entregue TF todavía activado. Este ensayo demuestra el funcionamiento de ese mecanismo privado de depuración; no certifica todos los contratos TF/RF/DR6/DR7 o puntos de ruptura externos.

Las fases cronometradas tuvieron cero breakpoints. El hijo conservó los bytes originales de KERNEL32; el padre restauró los ocho bytes y la protección antes de salir. Lanzador e hijo terminaron con código cero. Los 4.845 ejecutables/componentes del estado preparado se compararon sin deriva inesperada. `B62RT.EXE` es la salida de recursos prevista, identificada aparte. Ningún KERNEL32.DLL o NTDLL.DLL del sistema se modificó en disco.

## Tiempos de Windows: resultado negativo para promoción

QPC invitado: 1.193.182 ticks/s. La calibración de dos consultas consecutivas dio 40–41 ticks. Los siguientes son tiempos de lotes completos de ocho casos de API, con preparación de archivos y comprobaciones de contenido; no ciclos de CPU ni costes aislados del fragmento de ocho bytes.

| Fase | Variante | Tiempo QPC del lote, s | CPU del hilo, s |
|---|---|---:|---:|
| 0 | A original | 18,017052 | 0,5398272 |
| 1 | A original | 2,564770 | 0,7347648 |
| 2 | B alternativa | 1,763221 | 0,8097408 |
| 3 | A restaurado | 1,509661 | 0,8097408 |

Cada lote registró la misma I/O del proceso: 88 lecturas, 296 escrituras, 468 operaciones adicionales, 108.672 bytes leídos y 314.928 escritos. Las API de contabilidad se tomaron en los extremos del lote; no se registró cada instrucción durante la medición.

Comparar B sólo contra la mediana A aparentaría un ahorro del 31,25 %, pero B tardó un 16,80 % más que el último A y ambos registraron exactamente el mismo tiempo total de CPU de hilo. La amplitud de los controles originales impide atribuir esos porcentajes al parche. Tampoco se declara una regresión del código por la comparación B/A final. Una sola muestra B y el orden de este arranque no cierran calentamiento, actividad de otros procesos, planificación, paginación ni reloj.

El resultado obliga a conservar el original y a estabilizar primero los controles y repetir órdenes equilibrados en arranques independientes antes de atribuir una mejora Windows. Los aproximadamente 2,01 ciclos de ahorro Am386 del catálogo PIT v62 siguen siendo una medición histórica de fragmento en CPL0/IF=0; no se convierten en ciclos nuevos de Ring 3 ni en aceleración del sistema.

## Kernel, VGA y SFC: contratos separados

La atestación de RAM coincide con los 497 cuerpos auxiliares recientes del kernel, con cero diferencias, cero cuerpos no disponibles y cero coincidencias con los cuerpos v19. En los sitios se observaron 458 desvíos seleccionados, uno de referencia y 38 no disponibles por ese lector. Los bytes de un desvío seleccionado no prueban su frecuencia ni que se haya ejecutado en esta carga.

El observador de sesión encontró quince mapeos coherentes con VGA `[1,1,3,1]`, los trece sitios y sus trece indicadores a uno, utilizando el respaldo PAGEFILE identificado. No sustituye las pruebas pendientes de seis formatos, cargas gráficas prolongadas ni certificación de estabilidad.

SFC conserva su código nativo donde pudo leerse: 96 fragmentos coinciden, cero difieren y 92 quedaron no disponibles. Se excluye explícitamente el IAT del cargador; no se afirma atestar sus destinos por ocultar sus bytes. El indicador `10A50h` era cero. No se certifica protección plenamente inicializada, carga posterior a su inicialización, apagado limpio ni reinicios. No se identificó positivamente un PID/TID que reemplace NTOSKRNL por v19; en este ensayo no se reprodujo la deriva. No se desactiva SFC.

## Continuación SSA

Una tanda con presupuesto de 180 segundos terminó en 191,58 segundos, antes del arranque de la prueba, sin búsquedas nuestras simultáneas con los tiempos Windows. La cola quedó con 55 DONE, 111 DEFERRED y 19.851 PENDING, sin RUNNING.

Los máximos conservados por trabajo pasaron de 13.349 a 13.638 divisiones, de 423 a 430 descubrimientos DIV y de 228 a 235 descubrimientos SSA; las permutaciones permanecieron en 43. Son +289, +7, +7 y +0 en esa contabilidad, no una unión de candidatos nuevos certificados. Se guardó una copia SQLite independiente. No se asignó ni reutilizó espacio, ni se eliminó ningún trampolín.

## Instrumental y regresiones

El primer intento recibió ERROR_ACCESS_DENIED al crear el escritorio privado en el proceso restringido: ningún invitado había arrancado. Se conservan ambos recibos de esa tentativa. El reintento con permiso para crear el escritorio privado usó exactamente la misma copia preparada; nunca activó ventanas visibles.

El analizador inicial esperaba un encabezado abreviado que no coincidía con el registro real. Se corrigió y se incorporó el recibo real como regresión permanente, SHA-256 `b7b32864705a0ca2bb886c4f9ea20d87749a0333c6ea2dff1b633c8a9cb23112`. Pasan siete regresiones: registro real, truncamiento, corrupción de EAX, paso pendiente, breakpoints dentro de tiempos y prohibición de promover una única muestra B rápida, entre otras comprobaciones.

## Recuperación y almacenamiento

La copia nueva r7 queda archivada por CAS antes de retirar su RAW temporal y volver al criterio de una ISO y un RAW conservados. Los recibos `retirement*.json` identifican el cierre efectivo; no basta este texto para afirmar una eliminación.

Manifiesto: `reports/performance-v59/v62-pilots-r7-disk-CAS.json`, SHA-256 `5469386cc0911757efb628a03376c836e0ad39f5d2752bba137e144cf5f38f37`. Imagen r7 archivada: `66b52ae559e37643cc2caf3482152d31a350639eb7fcd6783ed97e16b3b226ef`. Conservar los bloques `storage/objects`, cfg/NVR del caso y los gzip verificados de RAM/PAGEFILE. No sustituyen el checkpoint funcional elegido por el usuario.

Para recuperar r7 a un directorio nuevo, desde la raíz del proyecto:

```powershell
@'
from perf_storage_v59 import OUT, materialize
materialize(OUT/'v62-pilots-r7-disk-CAS.json', OUT/'recovered/v62-r7/disk.img')
'@ | python -
```

Copiar después `86box.cfg` y `nvr` de `reports/performance-v59/windows/v62-pilots-r7/vm` a esa carpeta; verificar que todos los medios apuntan a copias independientes. Nunca arrancar directamente el RAW protegido. El constructor r7 rechaza destinos existentes; una repetición de Windows requiere un caso y una etiqueta nuevos, no sobrescribir recibos.

Las ISO históricas siguen recuperables con `documentation/maintenance-20261203/iso_recovery.py` y su paquete. La elección de medios está en `documentation/maintenance-20261205-v62-cleanup/REGENERACION-Y-LIMPIEZA.md`. No existe ISO v62 promovida.

## Prioridad siguiente

Estabilizar el control Windows y repetir A/B equilibrados; medir la planificación y esperas que separan tiempo transcurrido y CPU sin atribuirlas automáticamente a SFC; cerrar entradas y observadores antes de integración global. Continúan abiertos SFC/persistencia con reinicios, XCHG, DIV10, restauraciones de flags, 486/STOP 7Bh y CMOS. RAS y el manejador general de CMPXCHG8B no se modifican.
