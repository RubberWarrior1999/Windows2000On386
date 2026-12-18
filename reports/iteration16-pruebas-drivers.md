# Pruebas preventivas de drivers de Windows 2000 en 386

## Resultado

La matriz completa de ambos kernels v16 pasó **87.980 casos adicionales**, 43.990 por kernel. Comprueba los **2.323 sitios compilados de 43 imágenes de drivers**. Las pruebas específicas de detección de CPU y selección de rutas pasaron otros **33 casos**. No se encontró un defecto nuevo del parche en esta batería.

Se volvió a leer la instalación v16 mediante FAT16 en modo `rb`: los 179 archivos PE de drivers/componentes nativos, incluidos los 130 SYS PE, siguen correspondiendo a los binarios auditados. Los hashes de las 790 imágenes preservadas también se verificaron. No hay candidatos aritméticos alcanzados por el análisis de flujo del inventario instalado que hayan quedado sin cobertura o explicación. Este cruce incluye componentes de modo usuario como CSRSRV, que no deben confundirse con drivers de modo kernel.

## Qué se ejecutó

Cada sitio de driver pasó por la **entrada real de #UD y el retorno IRETD de los bytes finales de Windows 2000**, con cuatro estados de registros/flags y cuatro bases de carga. Se compararon registros, flags, memoria y retorno contra la instrucción nativa en un emulador independiente. La entrega inicial usa un marco de excepción suministrado por la prueba; no depende de que Unicorn genere #UD para una CPU 386, modelo que no ofrece.

En cada sitio también se verificaron las guardas de familia de CPU, número de procesadores, bytes, nombre, tamaño y checksum del módulo. En los sitios de memoria se probaron páginas ausentes, copia al escribir, solo lectura, páginas grandes, MMIO, direcciones fuera de la RAM admitida, operandos que cruzan páginas, el último operando completo de una página y direcciones sin alinear. CMPXCHG y CMPXCHG8B se probaron con comparación exitosa y fallida antes de cualquier escritura. La política conservadora para operandos que cruzan páginas sigue siendo el retorno al manejador nativo; estas pruebas no añaden cobertura para ese caso.

Los tests de características ejecutaron las funciones originales de UPDATE, LVCAM y LVCODEK con la mutabilidad de AC/ID modelada para evitar CPUID en CPUs sin soporte; la consulta de familia de TCPIP con información del sistema suministrada por la prueba; los filtros/continuaciones SEH de los probes CPUID de FIPS, KSECDD, SRV y TCPIP; y la consulta y selección de rutas MMX de Win32k. Los filtros y continuaciones SEH se prueban como componentes, sin atribuir a la prueba una simulación completa del dispatcher de excepciones.

## Comprobación obligatoria antes de futuras ISOs

`build_iteration3_iso.py` exige ahora, para iteraciones desde v16, la matriz completa vinculada a los hashes exactos de ambos kernels. `verify_driver_matrix_gate.py` comprueba cada resultado esperado por sitio, cruza los candidatos alcanzados del inventario instalado y exige conservar los catálogos validados, incluidos sitios recuperados de llamadas indirectas como el segundo fallo de AFD. Una prueba deliberada retiró, en una copia del informe, un caso de AFD RVA 0x1166D: la comprobación lo rechazó. El informe completo original sigue pasando.

Comandos reproducibles:

```powershell
python test_all_driver_sites_v16.py --iteration 16
python test_driver_feature_guards_v16.py
python verify_driver_matrix_gate.py 16
```

Las variantes nuevas necesitan inventario y contabilidad actualizados antes de generar la ISO. Probar solo lo que ya se incluyó en el catálogo no basta para descubrir una omisión.

## Evidencia

- `v16-all-driver-tests-20261011T185412Z/progress.json`: resultado completo y hashes de kernels.
- `v16-all-driver-tests-20261011T185412Z/cases.jsonl`: resultados individuales.
- `iteration16-driver-matrix-gate.json`: comprobación independiente de cobertura de pruebas y catálogos.
- `iteration16-current-driver-accounting.json`: correspondencia con la instalación v16 actual.
- `iteration16-installed-driver-coverage-ledger.json`: desglose por imagen y candidatos restantes.
- `v16-feature-guards-20261011T190423Z.json`: 33 pruebas de características.

## Límite práctico

Se ejecutaron componentes de los drivers y del manejo de excepciones, no el DriverEntry completo de cada dispositivo ni todas las operaciones de disco, red, vídeo o hardware. Las rutas privilegiadas y extensiones posteriores al 386 no se sustituyen indiscriminadamente; permanecen documentadas para análisis de sus guardas. Los candidatos sin frontera de código demostrada tampoco se convierten en instrucciones a emular. El resultado reduce el riesgo de repetir una omisión como AFD, pero no demuestra ausencia absoluta de futuras incompatibilidades.

Las pruebas son offline. No alteraron el disco, la ISO, el kernel ni el estado de la VM v16 en ejecución.
