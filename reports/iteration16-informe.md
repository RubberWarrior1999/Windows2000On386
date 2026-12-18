# Windows 2000 USP5.1 en 386: iteración 16

## Problema confirmado

La segunda caída de v15 fue STOP 1E / C000001D en AFD.SYS, RVA 0x1166D, bytes `F0 0F B1 11` (`lock cmpxchg [ecx],edx`). El kernel residente v15 era correcto. El sitio había quedado fuera del catálogo por el filtro anterior de alcanzabilidad. La evidencia se conserva en `v15-bsod-20261011T1408`.

## Alcance y cambios

Se verificaron los hashes de 790 imágenes preservadas y la correspondencia de los 179 archivos PE de drivers/componentes nativos instalados, incluidos los 130 SYS PE. No faltaron variantes instaladas. V16 conserva la cobertura de v15 y añade 188 sitios validados en 16 imágenes de drivers de la instalación y de los medios: AFD, TCPIP, NTFS40, NWLNKFWD, IPFLTDRV, IPSEC, NETBT, NWLNKIPX, NWLNKNB, PSCHED, SRV, BANSHEE, VOODOO3, 1394BUS, NWSIPX32 y NWSAP. No todas esas variantes están cargadas en esta VM.

AFD queda con 276 instrucciones reales cubiertas, incluidas 38 nuevas y la que produjo esta caída. Dos coincidencias adicionales eran alias de prefijos dentro de instrucciones vecinas. Se verificaron 50 alias de prefijos en el conjunto revisado: sus instrucciones canónicas ya estaban cubiertas.

El despacho conserva identidad exacta del módulo, tamaño/checksum y bytes, selección equilibrada por RVA, restricción family 3/uniprocesador, atomicidad, registros, flags y propagación de fallos de memoria. Se conserva la política de heap clásico sin CX8 y LSASRV. No se añadieron instrucciones privilegiadas ni coincidencias con relocaciones sin guardas adaptadas.

## Exclusiones

Entre 685 candidatos restantes, 672 se solapaban con otras instrucciones decodificadas independientemente. Los otros 13, todos en variantes de medios ausentes del inventario instalado, se documentan en `iteration16-unresolved-contexts.json`: el contexto local explica varios como inmediatos/desplazamientos; el resto carece de una frontera x86 demostrada. Se conservan sin aplicar. Las coincidencias de tablas de WINACPCI y ATMUNI tampoco se convierten en emulación ciega. El análisis estático no prueba ausencia de otras rutas futuras.

## Validación reproducible

71.060 casos superados entre ambos kernels: emulación exhaustiva, CR4, copia al escribir, interlocked, SHLWAPI, expansión y entrada real de excepción/retorno IRETD. Estos últimos incluyen AFD 0x1166D y 0x125E6 y ESENT 0x60F4D. Se comprueban accesos inválidos, límites de página, guardas de identidad, variantes con relocaciones descartadas y CMPXCHG fallido. Los informes están vinculados a los hashes exactos de los kernels en `iteration16-summary.json`.

ISO: `Windows 2000 - 386 installer v16 experimental.iso`, SHA256 `c47fa0dd49689064ebd959e876660b4cd446c46640182e8ca3ff15f78a29882c`. Se verificaron roundtrips de CAB, directorios ISO/Joliet y conservación de los payloads previos y sectores de arranque. Informe: `iteration16-iso.json`.

## Aplicación y observación

Se prepara una copia del disco v15; el original y su ISO se conservan. La herramienta comprueba igualdad completa de la copia antes de aplicar el kernel y exige que todos los bytes ajenos al kernel y a su asignación FAT permanezcan iguales. El resultado se documenta en `iteration16-vm.json`. La observación de arranque se añadirá tras verificar el shim residente v16. Las pruebas offline no equivalen a instalación terminada.

### Resultado del arranque

El 11 de octubre a las 14:43:05 America/New_York se abrió v16, PID 22916. A las 14:45 se verificó en RAM el shim residente completo contra el binario v16. El proceso System estaba activo; el registro de bugcheck estaba en cero, con 22.754 XADD y 12.851 CMPXCHG emulados. LSASS y Setup todavía no figuraban en esa captura temprana. Los logs y catálogos continuaban iguales al respaldo en esta primera observación. La VM queda ejecutándose.

La ventana v16 se enumeró correctamente, pero la captura visual falló dos veces con `foreground window did not report a process id`; por eso no se afirma una pantalla gráfica concreta. La evidencia del arranque procede de RAM, en `v16-first-boot-20261011T184521Z`, y la comparación de disco en `v16-watch-20261011T184545Z`. No se ha confirmado que haya superado el punto de instalación donde falló v15.

### Ampliación preventiva de pruebas

Se completaron 87.980 casos adicionales para todos los 2.323 sitios compilados de 43 imágenes de drivers en ambos kernels, incluida entrada real de #UD/IRETD, guardas y fallos de memoria, más 33 casos de detección de CPU y selección de rutas. La comprobación por sitio y el cruce con inventario/catálogos pasaron. El detalle y los límites se documentan en `iteration16-pruebas-drivers.md`. El constructor de futuras ISOs exige ahora esta batería completa vinculada al kernel exacto. No se cambió ni reinició la instalación en ejecución.
