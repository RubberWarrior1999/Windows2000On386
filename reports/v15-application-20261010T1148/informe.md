# Windows 2000 USP5.1 en 386: iteración 15

Aplicación iniciada el 10 de octubre de 2026 a las 07:48 America/New_York, según la programación solicitada.

## Cambios verificados

Se añadieron **2.014 sitios** a los dos kernels, conservando toda la cobertura v14. El catálogo nuevo contiene **37 imágenes exactas**: 36 controladores nativos y ESENT.DLL. Incluye los 17 controladores instalados con omisiones detectadas y variantes adicionales del medio/caché. Entre ellos están AFD, TCPIP, NETBT, IPSEC, PSCHED, IPFLTDRV, SRV y los controladores NWLNK.

AFD incorpora sus 238 sitios con evidencia de flujo, incluido el XADD de RVA 0x125E6 que produjo el STOP 1E. ESENT incorpora los 52 sitios indirectos revisados, incluido el XADD de RVA 0x60F4D registrado en la pila histórica de SERVICES. Se revisaron sus patrones de carga de operandos y código circundante. El vínculo de esa excepción con el error de seguridad sigue respaldado por evidencia fuerte; no se ha reconstruido una pila completa de aquella llamada.

También se admitió el CMPXCHG8B de TCPIP RVA 0x148B9 tras revisar la rutina completa. No se afirma que ese sitio causara un fallo observado ni que se haya establecido su selección por características de CPU.

El despacho de controladores usa árboles equilibrados por RVA y admite identidades de módulo distintas sin sobrescribir variantes por nombre. Conserva las guardas de nombre, checksum, tamaño y bytes, el requisito de un solo CPU family 3, la atomicidad, banderas y registros, y el tratamiento nativo de fallos de página. Se mantiene la política de heap clásico sin hardware CX8.

## Validación

**67.344 casos pasaron** sobre los kernels nuevos: comparación de instrucciones con ejecución nativa, AFD/ESENT/TCPIP, identidades incorrectas, operandos inválidos, páginas ausentes/protegidas, COW, límites de página, RAM frente a MMIO, CMPXCHG fallido, CR4 de diagnóstico, exports Interlocked y regresión SHLWAPI. Los 888 casos con la entrada real de excepción e IRETD incluyen el XADD histórico de ESENT. Son pruebas offline y no demuestran instalación completa.

`../iteration15-summary.json`, `../iteration15-coverage-verification.json` y los archivos `iteration15-*-tests.json` vinculan resultados y hashes. Las fuentes utilizadas están preservadas en `../../installer-v15`, con hashes en `../iteration15-source-snapshot.json`.

La ISO se generó a partir de v14. Se verificaron ambas vistas ISO/Joliet, los cabinets por expansión y los bytes previos fuera de los campos de directorio/volumen necesarios. SETUPLDR y la ubicación de arranque se conservaron. SHA256: `caf8b98527da1db5b46e1079a41b9f2d9e9965d0cc3db94cf518080bb931a3f2`.

## Exclusiones explícitas

El informe `../iteration15-catalog-review.json` conserva 1.086 candidatos sin aplicar, con motivos. Incluye coincidencias sin evidencia suficiente, variantes multimedia fuera del alcance de controladores nativos, instrucciones privilegiadas nuevas y HAL alternativos no seleccionados para este 386. Los 14 candidatos con relocaciones o solapamientos se conservaron fuera del parche; no se copiaron guardas de bytes incompatibles con relocación. El inventario original conserva también las formas no soportadas y otras extensiones de CPU.

La cobertura de usuario continúa limitada a direcciones preferidas y bytes exactos. No se promete cobertura exhaustiva de código generado, DLL reubicadas ni hardware alternativo.

## Disco y arranque

La instancia v14 se comprobó por PID, ejecutable, hora de inicio y pantalla azul de AFD antes de cerrarla. El disco v14 quedó preservado; su compresión NTFS, realizada con el emulador cerrado, conservó el SHA256 `6120a92201d4c6e54cd06561966f23354d2ecfc149dd3b601240a5ffb0b9780b` y recuperó espacio sin borrar archivos. La ISO v14 también se conserva.

La preparación v15 copia esa instalación y modifica únicamente el kernel, su tamaño y las asignaciones FAT necesarias. La comprobación de todos los demás bytes y los resultados de arranque se registran en `../iteration15-vm.json`. El estado vivo y la verificación del shim residente se añadirán al terminar la observación inicial.
