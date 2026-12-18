# Windows 2000 386 v17: animación a 200 ms

Se cambió exclusivamente la llamada que programa el temporizador periódico de la animación de arranque, de 50 a 200 ms. El retardo inicial sigue en 50 ms. Se conservan registros, flags, argumentos y retorno. El shim de instrucciones, sus catálogos, relocaciones y política LFH permanecen idénticos a v16.

Las pruebas específicas del temporizador pasaron 384 casos en tres bases de carga. Las seis suites de regresión y la matriz completa de drivers pasaron: 157,760 casos en total. La matriz cubrió 2.323 sitios por kernel, 43 identidades de módulo y 87.980 casos. Esto no demuestra compatibilidad completa ni instalación terminada.

La nueva ISO fue validada mediante extracción ISO/Joliet y roundtrip de los CAB. El disco v17 se copió íntegramente del disco detenido v16 y se verificó byte por byte antes de aplicar el kernel. Todos los bytes fuera de la asignación del kernel quedaron iguales; no se compactaron ni borraron los sectores libres en la copia final. Se conservaron v16, catálogos, BOOT.INI, CMOS y hardware actual c747/Cirrus.

Arranque v17: PID 24344, inicio 11 de octubre a las 19:31:59 America/New_York. Se verificaron el shim, la llamada y el trampolín residentes, y el campo Period del temporizador contiene 200. Se observó el logo blanco y la barra azul. No hay bugcheck en esta captura.

En 120 muestras durante aproximadamente 12 segundos, 55 estaban en BOOTVID y 113 tenían DPC inactivo. La medición previa de v16 tenía 118 de 120 muestras en BOOTVID y todas con DPC activo. Ahora hay ejecución del kernel entre dibujos, compatible con aliviar la saturación por animación. Estas muestras no miden el rendimiento total de instalación.

En la captura todavía solo aparece System: LSASS y Setup aún no se han iniciado. La instalación permanece incompleta. La VM queda encendida.

Evidencia: `C:\Users\user\Downloads\win2000-386-plan\reports\v17-boot-200ms-20261011T233411Z`; `iteration17-animation-build.json`, `iteration17-animation-tests.json`, `iteration17-summary.json`, `iteration17-driver-matrix-gate.json`, `iteration17-iso.json` e `iteration17-vm.json`.
