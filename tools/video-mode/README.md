# Preparar opciones de vídeo sin modificar un disco

Requiere Python 3 en el anfitrión. Usa una copia del `BOOT.INI` real de tu propia
instalación, manteniendo su ruta ARC y su selección de kernel.

```text
python tools/video-mode/boot_options.py --boot-ini BOOT.INI --mode normal --output BOOT.NORMAL.INI
python tools/video-mode/boot_options.py --boot-ini BOOT.INI --mode ligero --output BOOT.LIGERO.INI
```

El original nunca se modifica y se rechaza sobrescribir una salida existente.
El programa imprime hashes de entrada y salida. No monta, inicia ni escribe
imágenes de VM. Rechaza configuraciones multiboot o con NOGUIBOOT/SAFEBOOT para
que se revisen manualmente.

Compara el resultado antes de usarlo: la única opción que cambia es `/BASEVIDEO`.
Conserva una copia del original y coloca la variante elegida como `BOOT.INI` en
el volumen de arranque de tu copia privada. Si editas una imagen desde el
anfitrión, primero apaga Windows limpiamente y cierra su emulador. Nunca montes
para escritura una imagen que la VM tenga abierta. También puedes hacer el
cambio manual con Bloc de notas dentro del invitado y reiniciar normalmente.

La variante normal requiere un controlador SVGA funcional y configurado; quitar
BASEVIDEO no instala uno. La variante ligera solicita VGA básico. No añade
NOGUIBOOT, no cambia el kernel, Autochk ni políticas del sistema.

Consulta [la guía completa](../../docs/VIDEO-MODES.md) y
[la reparación Cirrus](../../docs/CIRRUS-ISA-REPAIR-20261218.md).

## Medir el modo activo dentro del invitado

`live_display_check.c` usa GetDeviceCaps sobre el DC del escritorio y contrasta
el resultado con EnumDisplaySettings/EnumDisplayDevices. No selecciona un modo
ni escribe el registro. Se construyó sin CRT para i386 con MinGW existente:

```text
i686-w64-mingw32-gcc -march=i386 -mno-sse -mno-mmx -O2 -fno-builtin -fno-stack-protector -nostdlib -Wl,--subsystem,windows -Wl,--entry,_start@0 -o VCHK1219.EXE live_display_check.c -lkernel32 -luser32 -lgdi32
```

Ejecutarlo dentro de Windows 2000 escribe `VCHK1219.TXT` en la raíz del volumen
de Windows; FlushFileBuffers confirma el vaciado del archivo. También retira
únicamente el acceso diagnóstico propio `VC1219.LNK` de la ruta histórica de
Inicio si existe. El código fuente permite revisar ambas escrituras. El
repositorio conserva los informes, no redistribuye un ejecutable de Windows ni
el sistema instalado. Una lectura del informe con la VM activa es evidencia de
la pantalla; no certifica por sí sola persistencia de todo el volumen.
