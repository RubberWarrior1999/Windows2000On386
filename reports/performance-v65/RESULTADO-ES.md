# Windows 2000 Performance v65 — continuación verificada

Investigación parcial. No hay nueva ISO ni DLL del sistema integrada. Strict, la ISO v43 y el checkpoint v62 conservan sus hashes completos. Las obligaciones pendientes impiden promover el candidato.

## 1. Contrato de CRYPT32

El candidato RVA `0xD56A` conserva seis bytes. El CFG del consumidor `0x2BCE3` encuentra una asignación que domina `0x2BE16`, pero dos llamadas intermedias requieren resúmenes completos de EDI. El objeto prestado y el puntero de almacén padre tienen obligaciones independientes de propiedad y vida. No se cierra la exportación pública por dominancia de una asignación interna.

Las siete consultas de consumidores reproducidas dan tres UNSAT bajo precondiciones y cuatro SAT de controles negativos. Se conservan las cinco UNSAT, tres SAT y 2.048 comparaciones CPL3 de v64. Las comparaciones Unicorn no acreditan el manejador #UD de Windows.

## 2. Biblioteca reutilizable de contratos

227 alternativas, 36 sitios, doce módulos y cinco grupos semánticos. La composición mantiene abiertas las premisas ausentes y los ciclos sin invariantes. Se comparte metodología de XP/NT4, sin trasladar offsets, permisos, certificados ni costes. La revisión de Pareto rechaza también intervalos no finitos, negativos e identidades de contrato ausentes.

## 3. Frecuencia dinámica

| Sitio | Entregas #UD históricas | Llamadas históricas completadas |
|---|---:|---|
| crypt32.dll 0xd56a | 4695 | Sin certificar |
| rpcrt4.dll 0x18527 | 1209 | Sin certificar |
| rpcrt4.dll 0xd299 | 1044 | Sin certificar |
| advapi32.dll 0x18cad | 484 | Sin certificar |
| rpcrt4.dll 0x1d8fb | 155 | Sin certificar |

Cada ensayo privado original registra 34,452 operaciones A y 17,748 B completadas por la aplicación; los contadores de entrada y epílogo coinciden en 52,200. El epílogo observado no es una pareja individual de CALL/RET. Los conteos se acotan a la copia y al CR3 identificado, sin atribuirlos a CRYPT32 del sistema.

## 4. Validación dentro de Windows 2000

Los ensayos existentes alcanzan cero fallos de la fixture: límites aritméticos y ambas ramas, dos hilos, COW de la asignación privada, lectura cruzada de página, guarda de datos, breakpoint de ejecución en la entrada y denegación de escritura en memoria de solo lectura. No prueban todos los observadores de excepción o depuración ni linealización SMP.

Los archivos de texto de ambos ensayos originales están dañados: solo 87 de las 108 filas son legibles completas. Las 108 filas se recuperan de RAM y PAGEFILE con identidad de proceso, código y constantes; las 87 filas legibles coinciden. Esto permite estudiar las mediciones, pero no aprobar la ruta de E/S ni estabilidad. Se conservan los archivos dañados sin corregirlos.

La revisión r2 se construye en una ruta independiente: prioridad alta, escritura write-through y dos fallos de lectura posteriores al incremento, con reparación mediante VirtualProtect de páginas privadas y reintento de la instrucción común. No cambia protecciones del sistema. Su estado real de ejecución consta en `revision-r2/windows`.

## 5. Ahorro observado del camino completo en Ring 3

Mismo llamador, alineación y cargas dentro de cada ensayo. Nueve controles A/A y dieciocho grupos ABBA/BAAB por arranque; PIT/QPC a 1.193.182 Hz. Los costes incluyen el consumidor completo y perturbaciones del sistema. No se identifica por separado preparación, CALL/RET, #UD y operación atómica.

| Operaciones por slot | Mediana A−B observada | Supera ruido A/A en todas las parejas |
|---:|---:|---|
| 64 | 83.014 µs/op | Sí, solo ese lote |
| 256 | 71.639 µs/op | No |
| 1024 | 216.352 µs/op | No |

Los dos arranques originales tienen RAM y registros de lanzamiento distintos, pero las 108 filas temporales son idénticas: son repeticiones deterministas del mismo estado inicial, no dos muestras estadísticas independientes. No se calcula un intervalo de confianza duplicando esas filas. No hay porcentaje de aceleración de Windows ni ciclos exclusivos de CPU certificados.

DX2-66, DX4-100 y Am5x86-133/160 siguen sin mediciones de este consumidor dentro de Windows. No se trasladan cifras CPL0, ROM, NT4 o XCHG a estas columnas. El perfil 160 MHz no certifica hardware físico.

## 6. Consolidación de las 227 alternativas

Se mantienen todas las variantes, incluidas las más largas, sus bytes y SHA-256, la asociación al sitio y los grupos semánticos. `acceptance-matrix.csv` y `.json` separan bytes potenciales, certificados, asignados y reutilizados. Los tres últimos permanecen en cero.

## 7. Reubicaciones

Se conservan y verifican 108 cargas simuladas y 35 controles HIGHLOW negativos. La matriz solo atribuye una simulación a la codificación exacta que la obtuvo. No se confunde simulación PE con el cargador real ni se emiten DLL del sistema con contratos pendientes.

## 8. Líneas anteriores

Se mantienen NTOSKRNL `0x53DCD` (47.184 entregas #UD históricas), los dos sitios KERNEL32, los 21 contextos SSA, XCHG de cuatro/cinco/seis bytes, guardados de flags, booleanas y productos constantes. Son líneas abiertas: este lote no genera certificados ni costes nuevos para ellas. Sus evidencias anteriores no se eliminan.

## 9. Matriz de aceptación y Pareto

La matriz contiene las 227 alternativas con frecuencia, tamaños, obligaciones, simulación, CPU, negativos y bloqueo. El conjunto medido de Pareto de las DLL queda sin determinar: los costes y contratos completos son desconocidos. `pareto.json` retiene las 227 opciones como incomparables y no declara dominancia por tamaño solamente.

## 10. Integración experimental

Bloqueada por propiedad/vida, observadores de pila y excepciones, depuración intermedia, estabilidad de E/S, cargador real y medidas comparables por CPU. La fixture privada permite avanzar sin sustituir DLL originales. Cero integración de DLL del sistema y cero promoción de ISO.

## Comprobaciones y reproducción

Regresiones: 52 ejecutadas, 0 fallos y 0 errores. Registro completo: `verification-tests-r2.txt`. Identidades de medios y fuentes: `verification-r2.json`.

Desde la raíz del proyecto:

```powershell
python recover_fixture_evidence_perf_v65.py 1
python recover_fixture_evidence_perf_v65.py 2
python analyze_contracts_perf_v65_r2.py 1
python analyze_contracts_perf_v65_r2.py 2
python -m unittest test_contracts_perf_v65 test_crypt_contracts_perf_v64 test_perf_v64 -v
python consolidate_contracts_perf_v65.py
```

Los preparadores y lanzadores crean rutas nuevas y no son idempotentes; no se deben repetir sobre un caso existente. La guía de recuperación de medios v62 sigue vigente.
