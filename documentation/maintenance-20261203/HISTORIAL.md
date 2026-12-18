# Historial técnico consolidado

## v1–v26: habilitación del 386 e instalación

El [historial anterior completo](../history-v1-v26/Windows-2000-386-History-ES.md) conserva cada iteración, observaciones humanas, incidencias de arranque/controladores, parches de loader/kernel, #UD/#PF, registros, SFC, entrada y almacenamiento. Incluye 56.736 registros históricos y 4.613 sitios únicos, con 30 manifiestos de kernel y 725 fuentes seleccionadas. No se vuelve a etiquetar todo como parches directos: muchos sitios se admiten mediante el shim, sin modificar el driver original.

El punto de partida fue el medio denominado `Windows 2000 (SP4).iso`, 594.280.448 bytes, SHA-256 `75ae5e4980e074377d3f0c2ab2e82dff0e3f80400da13c8e2d5a1479d2ccda1f`. Ese archivo no estaba presente al hacer esta limpieza. v22/v23 reutilizaron la ISO v21. La v26 sí estaba disponible y ahora tiene recuperación exacta certificada.

## v27–v43: rutas directas, atomics y optimizaciones del medio

| Línea | Trabajo y evidencia principal | Estado del medio |
|---|---|---|
| v27–v30 | BSWAP directo, piloto de suma nativa, motor de bloques, análisis XADD y ampliación de cobertura; `reports/iteration27*` a `iteration30*`, `build_advanced_386_v29.py`. | Trabajo heredado por la construcción v31; no se inventan ISO independientes ausentes. |
| v31 | Backend directo de 386, kernel/driver/usuario, referencias y alias; `reports/direct-386-v31/offsets.csv`, `reports/iteration31-iso.json`. | ISO construida; recuperación exacta disponible. |
| v32 | CMPXCHG y bloques; `reports/cmpxchg-v32/offsets.csv`, `test_cmpxchg*`, `build_cmpxchg_iso_v32.py`. | ISO construida y recuperable. |
| v33 | Rutas nativas de atomics en usuario con selección de familia; `reports/user-native-v33/offsets.csv`. | ISO construida y recuperable. |
| v34 | Interlocked en kernel, drivers y usuario; `reports/interlocked-v34/offsets.csv`, constructores `build_*_v34.py`. | ISO construida y recuperable. |
| v35 | Ampliación de atomics de usuario y guardas de inicio; `reports/user-atomics-v35/offsets.csv`. | ISO construida y recuperable. |
| v36 | CMPXCHG de constantes/sitios revisados, laboratorio de syscall; `reports/fixed-cas-v36/offsets-reviewed.csv`, `cas-syscall-lab-v36`. | No hay una ISO v36 publicada en los manifiestos conservados. |
| v37 | No se ha identificado un manifiesto canónico de ISO v37. | No se declara una revisión construida. |
| v38 | Ruta BTS de FLTMGR; `build_fltmgr_bts_v38.py`, pruebas ampliadas. | ISO construida y recuperable; syscall privado v36 excluido. |
| v39 | Rutas nativas de FLTMGR por CPU; `build_fltmgr_native_v39.py`, `reports/cas-expanded-v39`. | ISO construida y recuperable. |
| v40 | CAS indirecto, guardas y referencias; `reports/indirect-cas-v40`, constructor correspondiente. | ISO construida y recuperable. |
| v41 | Gráficos/kernel: cuatro BSWAP, cinco sitios de VideoPort con resultado nuevo, dos llamadas CAS de WIN32K; `installer-v41/graphics.json`. | ISO construida y recuperable. |
| v42 | Ocho refinamientos de codificación; pruebas del generador y roundtrip de copias principales/CAB. | ISO construida y recuperable. |
| v43 | Reutilización de reservas de selectores: 4.241 bytes reutilizados y 5.632 bytes de crecimiento evitado frente a v42, según manifiesto. Sin nuevas instrucciones en la ruta frecuente. | **Última ISO conservada.** No incluye las investigaciones posteriores. |

Los detalles exactos de cada cambio, hashes de padre/hijo, copias dentro de CAB y archivos sin cambios están en [iso-build-lineage.json](iso-build-lineage.json) y los `reports/iteration*-iso.json`. Un PASS de construcción acredita los controles documentados del medio, no estabilidad de Windows.

## v44: intercambio y bloqueo funcional

El intercambio genérico XCHG mostró diferencias de permisos/COW y excepciones; sigue rechazado. Se conservó una política para desactivar esa selección y las rutas originales. Esa corrección está preparada para el medio posterior, pero la ISO v47 no llegó a ensamblarse. Por tanto, no debe suponerse que conservar la v43 elimina retrospectivamente todos sus problemas experimentales.

## v45: siete propuestas de álgebra booleana

Las siete propuestas corresponden a cuatro sitios: NTOSKRNL `0xCAFB6`, NTKRNLMP `0xCF8D4`, MSVCRT `0x1BED` y `0x4117`. Pasaron siete consultas SMT, 4.480 comparaciones emuladas y 4.480 comparaciones nativas, incluidas 2.240 comparaciones nativas de excepciones continuas. El ahorro teórico conjunto es de 18 bytes sin duplicar propuestas solapadas; no representa espacio libre integrado.

La compactación cambiaba estados/fronteras de depuración. El [dictamen original](../../reports/boolean-validation-v45/RESULTADO-ES.md) y su discrepancia de CF en el motor se conservaron. No hubo integración en la ISO.

## v46–v47: alternativa MOVZX estricta

Se estudió sustituir `MOV CX,DX` por `MOVZX ECX,DX` manteniendo las tres instrucciones y direcciones en el bloque de MSVCRT. La v47 conserva bytes originales en disco y activa la sustitución solo para familia 3/UP mediante selección única. El selector añade 1.776 bytes; no añade comprobaciones de CPU por operación. Se probaron guardas, reversión, bases y excepciones.

El sitio principal comienza en RVA `0x4117`; el MOV está en `0x4119`, bytes `66 8B CA` frente a `0F B7 CA`. El hash de la variante original es `10b7483ac554b79c81c1039332a846bbd3e2ecac742b4de41e1dee56db900ffc`; otras MSVCRT no heredan esta aprobación.

El medio fue preparado y staged, pero `build_movzx_iso_v47.py assemble` requiere un `windows-tests.json` PASS que no existe. Los invitados no alcanzaron la sonda. **No hay ISO v47.**

## v48–v52: tamaños, LEA y MOV

| Línea | Resultado principal | Límite de aceptación |
|---|---|---|
| v48, prefijo 0x66 | Inventario, escrituras parciales, extensiones, pruebas nativas/ROM y costes; sin generalizar la limpieza de bits superiores. | Candidatos estáticos separados de sitios integrables; no nueva ISO. |
| v49, prefijo 0x67 | Auditoría separada de memoria explícita, cadenas/IO, XLAT y LEA. | Segmentos, memoria, excepciones y atomics siguen siendo obligaciones propias. |
| v50, LEA16 | 192 demostraciones, 952 codificaciones de muestra, 376 alternativas naturalmente del mismo tamaño. El truncamiento a 16 bits no exige mitades altas cero. | Los hallazgos lineales reales no se convirtieron en código probado; el LEA16 de USP10 se solapaba con datos reubicables. |
| v51, LEA32 | Condición de equivalencia de la dirección completa, contextos, CFG, dominadores, caminos y contraejemplos. | No basta con limpiar mitades altas si la suma desborda. Cero sitios PE reales 0x67 alcanzables aprobados. Discrepancia de contexto entre páginas en el modelo Am386 conservada como rechazo. |
| v52, LEA→MOV | 497 sitios de prueba simbólica de igual tamaño en el recorrido PE, incluidas 388 formas absolutas C7; variantes heredadas y relocaciones estudiadas. | C7 de igual tamaño pierde unos dos ciclos en el modelo 386 y empata en los 486 probados. No se asume que MOV siempre gane. Ningún sitio integrado. |

Consultas, contraejemplos, hexadecimales y costes se mantienen en `reports/operand-prefix-v48`, `address-prefix-v49`, `lea16-address-v50`, `lea32-address-v51` y `lea-mov-v52`.

## v53: secuencias completas con LEA

Se extendió la generación a operaciones vecinas y secuencias de varias instrucciones. Se ensayaron 21 familias sintéticas, 212 alternativas y las condiciones estrictas por frontera. Las pruebas y las mediciones completas detectaron formas más cortas pero más lentas: la sustitución por IMUL perdió unos 15–16 ciclos en los casos medidos, y el relleno NOP anuló ahorros. Se mantuvieron los originales cuando no había mejora.

RF/TF/DR6/DR7 y las excepciones se trataron por separado. Las primeras ROM con errores del propio arnés se conservaron como intentos descartados; no cuentan como PASS. Ver `reports/lea-sequences-v53`.

## v54: nueva política de máximo rendimiento y componente real

La flexibilización de TF/#DB permitió reabrir 191 candidatos bloqueados por depuración; no se aprobaron automáticamente. Se compactó un helper real de MSVCRT de 49 a 47 instrucciones, eliminando dos XOR y utilizando MOVZX. Se remapearon saltos internos y al bloque lejano; se conservaron entradas externas, pila y lecturas originales.

El RET pasó de `0x416D` a `0x4169`. Se certificaron **cuatro bytes de código** disponibles en `[0x416A,0x416E)`. No se reutilizaron, no se eliminaron trampolines y no se redujo el tamaño del archivo ni una reserva de memoria. El mapa completo está en `reports/maxperf-v54/component.json`.

Pasaron las 65.536 palabras de control en dos bases, comparando original/estricta/compactada. Las ROM de las cuatro CPU comprobaron fallos y retorno. Las mediciones del helper completo dieron aproximadamente 1–3 ciclos por llamada ahorrados en el modelo Am386 y alrededor de dos en los 486 probados, según camino. La prueba posterior del llamador demostró que AF queda sobrescrito antes de consumirlo. Todo sigue siendo laboratorio.

## v55: superoptimización aritmética general

Se incorporaron SSA, productos completos de 8/16/32/64 bits, MUL/IMUL, desplazamientos dobles, booleanas y secuencias sin LEA. La generación combina haz, programación dinámica de coeficientes, cadenas de suma/resta y ModR/M/SIB. La caché incluye precondiciones y observables. Los presupuestos limitan ventanas, familias y módulos; no se declara un óptimo global.

- Inventario lineal: 3.310 imágenes y 90.906.933 instrucciones; no acredita alcanzabilidad.
- Recorrido prioritario: 13 variantes PE y 92 ventanas modeladas; cinco ventanas heredadas de 16 bits.
- 78 alternativas sintéticas demostradas; ningún nuevo sitio real de esta fase promovido.
- 1.216 comparaciones del modelo, 2.496 de candidatos, 1.896 del filtro concreto y 192 de conteos CL conocidos.
- 107 testigos SAT únicos reproducidos como regresiones.
- 60 pares/control medidos y 50 frentes de Pareto en cinco perfiles de CPU. Los resultados pertenecen a 86Box/PIT.

La revisión final detectó 11 rutas de consultas SMT sobrescritas por ejecuciones posteriores. Se volvieron a demostrar las 78 parejas y las consultas finales ahora tienen nombres inmutables por contenido. Se preservaron los informes anteriores como historial. El [catálogo final](../../reports/superopt-v55/catalog-final.json) apunta a las pruebas revalidadas.

El contraste independiente de excepciones/depuración con QEMU pasó, pero sus artefactos y ejecutores se retiraron después por petición del usuario; solo se conserva el [resumen histórico](retired-validation-summary.json). Las pruebas del sistema Windows no pasaron: WINNT.1 no alcanzó la sonda y WINNT.0 falló cargando SYSTEM incluso con los archivos originales restaurados. No se había cargado el componente candidato en ese último intento.

## Estado final y pendientes

La referencia y todos los controles de seguridad siguen separados de los prototipos. Falta disponer de una base Windows que permita ejecutar las pruebas completas de instalación, escritorio, aplicaciones, estabilidad y comparación de rendimiento. No se promovieron v47/v54/v55. La limpieza elimina medios y trabajo de QEMU, no elimina esos pendientes ni convierte el disco conservado en una base estable.
