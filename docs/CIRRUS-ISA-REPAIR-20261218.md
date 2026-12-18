# Reparación Cirrus ISA y comprobación del escritorio

El 18 de diciembre de 2026 se recuperó el vídeo normal en la **copia privada de
uso** de Windows 2000: 86Box 5.2 build 8000, Am386 DX-40, 387, 32 MB de RAM y
Cirrus GD5434 ISA. Se observó la animación original y llegada al escritorio.

| Lectura real del invitado | Primera prueba | Segunda prueba |
|---|---|---|
| Controlador | VgaSave / VGA | Cirrus Logic GD5434 ISA |
| Resolución | 640×480 | 800×600 |
| BITSPIXEL × PLANES | 4 × 1 | 16 × 1 |
| EnumDisplaySettings, bits | 4 | 16 |
| Frecuencia declarada | 1 Hz, valor del VGA básico | 60 Hz |
| Resultado | 16 colores, negativo | 65.536 colores, normal |

Los informes [VGA](../evidence/video-20261218/vga-live.txt) y
[Cirrus](../evidence/video-20261218/cirrus-live.txt) proceden de GetDeviceCaps,
EnumDisplaySettings y EnumDisplayDevices sobre el escritorio activo. No son
capturas de un DIB ni una inferencia basada sólo en el color del fondo.
NUMCOLORS=0xFFFFFFFF es el valor no paletizado de GDI; los 16 bits se acreditan
por BITSPIXEL, PLANES y dmBitsPerPel, no por interpretar ese valor como colores.

## Cambios y receta

1. Apagar Windows limpiamente y cerrar su VM. Confirmar que el disco admite
   acceso exclusivo y bloquear el lanzador mientras se modifica la copia privada.
2. Conservar el SYSTEM y SYSTEM.ALT actuales, hashes y auditoría FAT. No usar
   un hive histórico que pueda perder cambios recientes del usuario.
3. Usar el controlador Cirrus **nativo** de la misma instalación. Los hashes
   de esta prueba son CIRRUS.SYS
   `9d5f3add8d0853ac11dfe459a1b8985a4f4150b91ee1e17131090b31e1881d36`
   y CIRRUS.DLL
   `599cc1c2e3b548114d440229e45ed33b55ec89e39315cea7cbb7a066ed21675b`.
   El repositorio no redistribuye esos archivos.
4. Configurar el servicio y Device0 según
   [el plan tipado de registro](../evidence/video-20261218/cirrus-registry-plan.json),
   preservando todo valor ajeno. El plan corresponde a ControlSet001/002 y al
   perfil 0001 de **esta** instalación; no importar a ciegas en otras.
5. Conservar el formato de registro 1.3. El editor hivex introdujo índices `lh`
   nuevos; se convirtieron a `lf` con los primeros cuatro caracteres originales
   del nombre, respetando mayúsculas/minúsculas. Se verificó igualdad de todas
   las claves, tipos y valores antes/después de esa conversión. Esto permitió
   conservar la configuración tras arrancar, pero por sí solo no activó Cirrus.
6. Añadir `ReportDevice`, REG_DWORD=1, en la clave del servicio Cirrus permitió
   la segunda prueba de detección ISA. El análisis del VIDEOPRT.SYS exacto
   `40cd79d6c94bdffdcc6e384255b2eb4e7d3860a5dea95ca2368fd4e41db1fa5b`
   identificó la consulta en RVA 0x639c y el despacho VideoPortInitialize en
   0x8894: ese valor activa el bit 0x20 y la ruta heredada. No se parcheó código
   del controlador ni del kernel para este cambio.
7. Mantener BOOT.INI sin BASEVIDEO/NOGUIBOOT para el perfil normal. Verificar
   FAT duplicada, ausencia de cadenas cruzadas/huérfanas y hashes de archivos
   ajenos antes de arrancar. Conservar SYSTEM.ALT y las referencias protegidas.
8. Arrancar una sola VM y medir el escritorio. Se usó el
   [comprobador i386](../tools/video-mode/live_display_check.c), que no cambia
   el modo de vídeo. Los informes se escribieron y vaciaron antes de leerlos.

La segunda prueba cambió únicamente configuración del registro y añadió un
comprobador propio temporal de Inicio. Este retiró su acceso al ejecutarse.
Se preservaron los resultados negativos y las copias pequeñas del registro;
no se crearon copias completas adicionales del disco. La referencia reparada
CAS `6bd3e45f…` y el RAW de investigación se mantuvieron protegidos.

## Alcance y rendimiento

Esta prueba acredita el arranque y color del escritorio de la copia privada.
No certifica una instalación nueva desde ISO, hardware físico ni una nueva
matriz completa de apagado/reinicio/persistencia después del cambio gráfico.
La integridad previa al arranque sí se comprobó; la lectura del informe durante
la ejecución no sustituye una auditoría completa después de cerrar el volumen.

El usuario confirmó la llegada al escritorio y observó mayor lentitud frente
al VGA de 16 colores. No se ha medido todavía una diferencia controlada de
rendimiento. Por petición del usuario, el modo normal queda como predeterminado
y [el modo ligero](VIDEO-MODES.md) se conserva como alternativa opcional.

La secuencia de detección de vídeo PnP y heredado también puede contrastarse en
la [documentación pública de VideoPort de ReactOS](https://doxygen.reactos.org/d9/d6a/videoprt_8c_source.html).
Es una referencia auxiliar; las direcciones y el resultado de esta prueba se
obtuvieron del binario exacto de Windows 2000 y de la VM local.
