# BSOD v18 al reanudar la instalación de Windows 2000

Instancia exacta: 86Box v18, PID 14492, inicio 2026-10-13 05:11:37 UTC. La VM permanece en la BSOD. Se conservaron `screen.jpg`, `guest-ram.bin`, `capture.json`, `runtime-v18.json`, `address.json` y `module.json`. Las dos lecturas completas de RAM fueron iguales, lo que confirma un estado estable después del STOP.

## Hallazgo

La pantalla y el array de bugcheck del kernel coinciden en `STOP 0x0000001E`, código `0xC000001D` (instrucción no válida), EIP `0xFEE24BAD`. Los bytes residentes en esa dirección son `F0 0F C1 01`: `lock xadd dword ptr [ecx], eax`, una instrucción ausente en un 386.

`TCPIP.SYS` está cargado en `0xFEDDF000`, por lo que la dirección corresponde a RVA `0x45BAD`. La cabecera PE residente tiene timestamp `0x4858DDD0`, checksum `0x51D12` y tamaño de imagen `0x4E300` (320256 bytes). La lista activa de módulos registra tamaño alineado `0x4F000` y el mismo checksum. El archivo instalado `/WINNT.1/SYSTEM32/DRIVERS/TCPIP.SYS` tiene SHA-256 `80af01f8079a33934d674ca71fd4b90256119cf720a476996b31d055253a74fc`; el binario preservado en la auditoría tiene ese hash y los mismos bytes en RVA `0x45BAD`.

El sitio está presente en el catálogo compilado de v18 (`installer-v18/ntoskrnl.exe.manifest.json`, RVA decimal 285613) con identidad de `tcpip.sys`, checksum 335122, tamaño de imagen 320256 y bytes exactos. Por tanto, no se omitió de la enumeración de instrucciones.

La causa del fallo está en la selección de módulos del despachador de #UD. El código actual elige `KeLoaderBlock` siempre que su puntero sea distinto de cero. En esta RAM aún apunta a `0x80088000`: su lista contiene 19 módulos de arranque y no contiene TCPIP. La lista activa, encabezada en `0x804815C0`, contiene 50 módulos, entre ellos la entrada de TCPIP en `0xFF0BADA8`, con rango `0xFEDDF000–0xFEE2E000` e identidad esperada. El despachador no encuentra el módulo en la lista antigua, deriva al manejador nativo y se produce la BSOD. El contador `native_fallback` es 1 y `first_native_eip` corresponde al EIP del STOP. El shim v18 residente, incluido su temporizador de 200 ms, se verificó en RAM.

## Corrección propuesta

En una nueva iteración, usar la lista activa de módulos para el despacho de drivers una vez inicializada. Durante el arranque temprano, cuando esa lista aún no exista o esté vacía, conservar la ruta de `KeLoaderBlock`. Mantener las guardias actuales de nombre, checksum, tamaño, RVA y bytes de instrucción. La selección debe validarse también si `KeLoaderBlock` sigue siendo distinto de cero después del arranque.

Agregar una prueba de #UD con ambas listas coexistiendo: la antigua contiene solo drivers de arranque y la activa contiene TCPIP. Ejecutar el sitio real `0x45BAD` y verificar semántica atómica, registros, flags y retorno. Repetir la matriz completa de drivers y los fallos de memoria antes de generar otra ISO o aplicar un kernel a una copia de la instalación. Las pruebas anteriores forzaban `KeLoaderBlock=0` en su caso de driver, por eso no detectaron esta ruta.

No se ha reiniciado, cerrado ni modificado la instancia fallada. Esta evidencia identifica una falla del despacho de v18; no demuestra que no existan otros sitios o problemas posteriores.
