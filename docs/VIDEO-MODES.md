# Modo normal y alternativa ligera

El modo predeterminado de uso es vídeo normal con la animación original. Para
la VM privada Am386 DX-40 se preparó Cirrus GD5434 ISA a 800×600 y 16 bits
(65.536 colores). **16 bits no significa 16 colores**. Los resultados medidos
están en [el informe Cirrus](CIRRUS-ISA-REPAIR-20261218.md).

El usuario solicitó conservar una alternativa de menor carga gráfica, sin
convertirla en requisito de compatibilidad del 386.

| Perfil | Controlador esperado | Resolución y colores | Opción de arranque |
|---|---|---|---|
| Normal, predeterminado | Cirrus nativo | 800×600, 16 bits | Sin BASEVIDEO |
| Ligero, opcional | VGA básico / VgaSave | 640×480, 16 colores | BASEVIDEO |

## Cambiar de modo y volver atrás

1. Guarda el `BOOT.INI` de tu instalación. Identifica el volumen de **arranque**;
   puede ser distinto del volumen donde está WINNT. No supongas que siempre es C:.
2. Conserva la ruta ARC y la opción KERNEL de esa instalación. Para el modo
   ligero añade `/BASEVIDEO` al final de su entrada, después del título entre
   comillas. Para volver al normal retira únicamente `/BASEVIDEO`.
3. Puedes preparar copias sin tocar el original con
   [boot_options.py](../tools/video-mode/README.md). Revisa el cambio antes de
   colocar la variante elegida como `BOOT.INI`.
4. Si trabajas desde el anfitrión, apaga Windows limpiamente y cierra la VM
   antes de montar o modificar su imagen. No hace falta duplicar el disco.
5. Arranca normalmente y comprueba Propiedades de pantalla. En modo normal
   deben estar disponibles los modos del controlador SVGA; en ligero se espera
   VGA de 16 colores. Verifica también la animación original.

Ejemplo ilustrativo: **no copies la ruta ARC o el kernel de este ejemplo sobre
una instalación diferente**.

```ini
[operating systems]
multi(0)disk(0)rdisk(0)partition(1)\WINNT.1="Windows 2000 386-compatible" /fastdetect /KERNEL=V66KRNL.EXE /BASEVIDEO
```

Mantén la misma entrada sin `/BASEVIDEO` para recuperar el modo normal. Ninguno
de estos perfiles añade `/NOGUIBOOT`, salta CHKDSK, desactiva Autochk/SFC ni cambia
HAL, CPU o garantías del kernel. La animación original sigue siendo el objetivo.

## Rendimiento

El usuario observó más lentitud con el nuevo modo de color completo. No se ha
medido todavía una comparación controlada. VGA puede reducir el trabajo gráfico
por tener menos píxeles y colores, pero también pierde aceleración y calidad;
su ventaja depende de la aplicación y de la carga del anfitrión.

Compara la misma CPU Am386 DX-40, RAM, disco, tareas y carga del anfitrión.
Registra tiempo de arranque y operaciones concretas, no sólo la sensación del
ratón. Como opción intermedia, prueba 640×480 a 16 bits desde Propiedades de
pantalla si Cirrus ofrece ese modo. No cambies comprobaciones del sistema para
obtener una cifra más favorable.
