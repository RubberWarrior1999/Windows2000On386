# v24: STOP 0x7B al cambiar a placa Pentium II

## Evidencia conservada

- La pantalla mostró `STOP 0x0000007B (0xF741B84C, 0xC0000034, 0, 0)`, `INACCESSIBLE_BOOT_DEVICE`.
- Se leyó la RAM de la instancia v24 PID 18552 sin pausarla ni enviarle entradas. Las dos lecturas de 128 MiB tuvieron el mismo SHA-256; las 24 muestras de PC quedaron en `0x803A5B8D` (HLT tras el bugcheck). Archivos: `capture.json`, `guest-ram.bin`, `ram-analysis.json`.
- El parámetro 1 es una `UNICODE_STRING` con `\ArcName\scsi(0)disk(1)rdisk(0)partition(1)`. `0xC0000034` significa `STATUS_OBJECT_NAME_NOT_FOUND`: el sistema no pudo resolver esa ruta de arranque.
- El disco Windows v24 contiene un `BOOT.INI` para `multi(0)disk(0)rdisk(0)partition(1)\WINNT.1`. El disco auxiliar `boot-cd-386.img` de v21 contiene un `BOOT.INI` para `signature(b985f73d)disk(1)rdisk(0)partition(1)\WINNT.1`.
- La configuración observada durante la primera BSOD colocaba el disco auxiliar v21 en IDE 0:0 y Windows v24 en IDE 0:1, usando `ide_isa_2ch`. Por eso arrancó la entrada de v21 y el núcleo buscó una ruta `scsi(0)disk(1)` que no apareció.
- El disco v24 se preparó con `PCI.SYS` de SP4 y `Services\PCI\Start=0` en ambos ControlSet. `atapi`, `pciide`, `intelide`, `disk` y `partmgr` ya tenían `Start=0` en las versiones anteriores. La BSOD no identifica por sí sola cuál controlador enumeró o dejó de enumerar el disco.

## Prueba adicional no concluyente

Tras cerrarse la VM, se guardó la configuración inicial como `86box-before-clean-test.cfg` y se intentó un arranque controlado con Windows v24 como único disco maestro IDE 0:0, `ide_pci` e ISO v24. Durante ese arranque la configuración volvió a mostrar el disco auxiliar v21 como esclavo, `ide_isa_2ch` e ISO v21, y la VM se cerró. La pantalla todavía mostraba STOP 0x7B. Hubo cambios concurrentes de configuración, por lo que esa ejecución **no valida ni refuta** el arranque con un solo disco e IDE PCI. No se volvió a editar la configuración.

## Interpretación y siguiente prueba

La causa inmediata demostrada es la ausencia de la ruta de dispositivo ARC solicitada. La discrepancia entre el BOOT.INI auxiliar de v21 y el disco v24 autoarrancable es un factor reproducible y evitable; también puede intervenir la enumeración del IDE en la placa nueva. No hay evidencia de una instrucción 486 ilegal en esta BSOD.

Cuando el usuario termine de cambiar la placa y sus ajustes, probar una configuración estable: v24 como único disco IDE 0:0; retirar `boot-cd-386.img`; seleccionar el IDE PCI de la placa o, si se usa ISA16, desactivar el IDE integrado y evitar colisión de puertos; ejecutar detección automática del disco en BIOS. Registrar configuración exacta, BOOT.INI efectivo, STOP y ruta ARC. Mantener v23 como respaldo y no modificar su disco.

El ratón InPort `msbus` de v24 sigue sin verificarse en un escritorio: el usuario cambió de placa durante el primer arranque. El ratón Logitech bus de v23 no tiene un controlador compatible confirmado en Windows 2000. Esto requiere una prueba aparte cuando el arranque esté estable.
