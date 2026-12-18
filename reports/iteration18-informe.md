# Windows 2000 USP5.1 para 386 — iteración 18 experimental

Se generó `C:\Users\user\Downloads\Windows 2000 - 386 installer v18 experimental.iso` (612311040 bytes, aproximadamente 584 MiB).

SHA256: `a146f0530d8125bf4731af684a6e9bb21d625369668e46a2cd814a5ab28468e7`.

## Cambios incluidos

- Se conservó la cobertura de v17 y se añadieron los 159 sitios validados de TxfAux.dll: 134 LOCK XADD y 25 LOCK CMPXCHG. Incluye RVA 0xcb45, que detuvo setup.exe al finalizar la fase gráfica, y RVA 0xc060, observado anteriormente en dllhost.
- Se extrajeron sin ejecutar los instaladores de seis paquetes de SVCPACK. Contienen tres imágenes distintas de update.exe; se incorporaron sus 13 sitios validados, incluyendo los sitios de los contextos históricos. No se aplicaron parches indiscriminados a coincidencias de datos.
- Los módulos nuevos tienen despacho equilibrado por dirección preferida, guardias de cabecera PE (base/tamaño/checksum/timestamp), bytes exactos e identidad de ,construcción. Si la cabecera está paginada, se deriva a un fallo de página nativo de lectura antes de emular. Las operaciones conservan registros, flags, atomicidad UP y las guardias de memoria del shim anterior.
- Los kernels finales están en I386/NTOSKRNL.EX_, I386/NTKRNLMP.EX_ y dentro del SP4.CAB reconstruido. Se verificaron sus 158 miembros: únicamente se sustituyeron los dos kernels; los otros 156 permanecen idénticos. Se probó que el verificador rechaza los kernels originales y la modificación de otro miembro.
- I386/SFC.DL_ contiene una política propia limitada por SHA-256 para los dos kernels, LSASRV, SYSSETUP y SFC de esta edición. Solo interviene en las dos llamadas privadas de SFC a WinVerifyTrust tras un rechazo nativo. Los archivos no listados, bytes diferentes, nombres distintos y errores de lectura conservan el resultado nativo. No se ha fabricado una firma Microsoft/WHQL ni se ha desactivado WFP o reemplazado WinVerifyTrust globalmente.
- Se mantienen el temporizador de animación de 200 ms y el heap clásico en ausencia de CX8. No se cambió LSASRV respecto de v13, ni hardware, ratón o emulador.

## Política SFC y sus límites

La lista de identidades está incorporada en la DLL; es una política de compatibilidad, no un certificado de publicación ni una firma Microsoft reparada. Para los cuatro archivos externos se exige tamaño y SHA-256 completos. SFC comprueba su propia imagen con SHA-256 normalizado: se omiten únicamente el campo del digest incorporado y el checksum PE, para evitar una dependencia circular. El digest incorporado del archivo se compara además con el de la DLL cargada. No se omite código, tablas de importación, relocaciones ni otros contenidos.

El hash se ejecuta mediante código 386 propio, sin depender de SHA-256 nativo de Windows 2000 ni introducir BSWAP/CMPXCHG/XADD en el verificador. El archivo se abre solo para lectura, sin compartir escritura/borrado durante el cálculo. Fallos de apertura/lectura, lecturas parciales y cambios de tamaño fallan de forma conservadora.

Se comprobó que las copias directas de LSASRV y TxfAux de la ISO coinciden con las auditadas. SETUPUSP incluye otra SYSSETUP que difiere en un byte de contenido y el checksum; se conserva el paquete y la política Microsoft nativa para esa imagen. En las tablas CAB embebidas de los once EXE de SVCPACK no se encontraron kernels ni SFC/LSASRV adicionales. Esto no constituye una auditoría universal de instaladores arbitrarios anidados. Las actualizaciones externas futuras deberán revisarse antes de usarlas con esta edición.

Las disposiciones de las estructuras se contrastaron con los binarios locales y la documentación de [WINTRUST_DATA](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_data), [WINTRUST_FILE_INFO](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_file_info) y [WINTRUST_CATALOG_INFO](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_catalog_info). La documentación actual no prueba por sí sola el comportamiento de los binarios antiguos.

## Verificación realizada

175334 casos offline aprobados sobre los binarios finales:

| Grupo | Casos |
|---|---:|
| Shim completo | 68788 |
| Matriz de drivers | 87980 |
| Sitios nuevos y guardias de usuario | 13416 |
| Entrada real de excepción e IRETD | 2280 |
| CR4 | 1024 |
| COW | 800 |
| Interlocked | 504 |
| Animación | 384 |
| SHLWAPI | 128 |
| Política SFC, SHA-256 y llamadas reubicadas | 30 |

La matriz verifica los 2323 sitios de drivers compilados por kernel y contrasta el inventario con los 391 archivos PE de drivers/nativos presentes al final de v17. Una variante MWWDM de la caché no figuraba en el inventario anterior; se preservó y revisó por separado. Sus dos coincidencias 0F C7 pertenecen al desplazamiento de JNE seguido por MOV, no a instrucciones CMPXCHG8B. No se añadieron parches para ellas.

Se verificaron SHA-256 con vectores vacíos, abc, límites de bloques y mensajes multibloque; positivos y negativos de la lista de archivos; retorno nativo exitoso; rutas de archivo y catálogo; errores de lectura; registros y limpieza de pila; los dos CALL originales en tres bases de carga tras relocaciones reales del PE. Los Win32 APIs y WinVerifyTrust fueron modelados en estas pruebas; no se ejecutaron los proveedores de confianza dentro de Windows 2000.

La ISO se verificó por extracción ISO/Joliet, roundtrip de CAB, inventarios/hashes, checksum PE y conservación de las posiciones de arranque. `iteration18-summary.json` y los reportes individuales contienen los resultados. Los scripts principales quedaron preservados en `installer-v18/build-source-snapshot`; las dependencias y entradas permanecen en el proyecto. No es un paquete autónomo de construcción.

## Estado y siguientes validaciones

La ISO está creada y sus pruebas offline pasaron. **No se ha arrancado v18 ni realizado una instalación completa con ella.** El control de publicación continúa BLOCKED por falta de las pruebas completas de instalación y confianza en el invitado; no por omisiones de los sitios conocidos. Se conserva esa distinción en `iteration18-release-preflight.json` y no se ha rellenado un reporte de aprobación ficticio.

Antes de distribuirla como validada: instalar dos veces desde discos vacíos, comprobar finalización de COM+/MSDTC y actualizaciones, llegar al escritorio, reiniciar y ejecutar SFC verificando hashes instalados/residentes y todas las fuentes de recuperación. La cobertura es para una CPU family 3, uniprocesador y los módulos/sitios exactos indicados. Los binarios reubicados, código generado y otras formas no resueltas no tienen garantía universal. Los tests de instrucciones no simulan todas las operaciones de los drivers ni del hardware.

La VM v17, su disco, su ISO y el diálogo de setup.exe no fueron modificados por este trabajo. Crear la ISO no repara automáticamente la instalación abierta ni su kernel restaurado en disco. El problema previo de UART de 86Box tampoco se modifica con esta ISO.
