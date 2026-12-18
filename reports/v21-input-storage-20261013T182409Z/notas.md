# v21: IDE PCI e InPort disponibles sin retirar IDE ISA

Se prepararon una ISO nueva y una copia preservada de la instalación existente. No se arrancó la VM ni se cambiaron su placa, CPU o ratón. La configuración de la copia conserva ATC1762, Am5x86 y logibus, como estaban en el origen. `start-v21.ps1` abre la copia cuando el usuario decida ejecutarlo; no se ejecutó durante la preparación.

- ISO: `C:\Users\user\Downloads\Windows 2000 - 386 installer v21 experimental.iso`.
- Disco: `C:\Users\user\Downloads\win2000-386-plan\vm\windows2000-386-v21\windows2000-v21-2gb.img`.
- Manifiesto y hashes: `iteration21-summary.json`.

## Selección de controladores

PCIIDE e INTELIDE están instalados con Start=0 en ambos conjuntos de control. Se incorporaron asociaciones de arranque para los IDs de hardware que MSHDC.INF asigna a esos controladores, incluidos Intel PIIX/ICH, VIA 0571 y el identificador compatible genérico PCI CC_0101. Los canales Primary_IDE_Channel y Secondary_IDE_Channel se asocian a ATAPI. La ruta ISA *PNP0600 y ATAPI permanecen disponibles.

Windows selecciona según el hardware enumerado. INTELIDE/PCIIDE gestionan el controlador PCI y ATAPI sigue interviniendo en los canales: no son tres alternativas mutuamente excluyentes, ni se elige por marca del procesador. Esto tampoco elimina un conflicto real si el IDE integrado y una tarjeta ISA ocupan los mismos recursos.

INPORT.SYS está instalado y su servicio Start=1 pertenece a Pointer Port. Los IDs *PNP0F02 y *PNP0F0D tienen asociaciones de clase y servicio; también se completó la asociación del dispositivo InPort que ya existía en el registro. No se inventaron recursos de IRQ/puerto ni un dispositivo ausente. El Logitech bus configurado no se ha probado con InPort y no se afirma que ambos protocolos sean intercambiables.

La ISO contiene esos cambios en HIVESYS.INF, copia explícita en TXTSETUP.SIF/DOSNET.INF y un INPORT.SY_ verificado mediante descompresión. Los kernels, SP4.CAB y SFC original de v20 se conservaron byte por byte. Los binarios IntelIDE/PCIIDE ya estaban en la ISO; se mantuvieron sus bytes exactos.

## Verificación

Se comprobaron las 190 entradas del plan, la preservación semántica de los demás valores y claves del hive, su formato/checksum y una lectura independiente con libhivex. Se verificaron todos los archivos instalados ajenos al cambio y los bytes del disco fuera de las regiones autorizadas. Se compararon los contenidos de la ISO en sus árboles ISO9660 y Joliet y su imagen El Torito. Las fuentes permanecen intactas.

La comprobación opcional RegLoadAppKey del anfitrión rechazó tanto el hive original como el modificado con error 1009; ese resultado es inconcluso y no se presenta como una validación de Windows 2000. El detalle queda en native-hive-validation.json.

Falta validación real: arranque ISA, arranque PCI sin conflictos, detección del ratón y movimiento/botones. No se garantiza que estos cambios expliquen todos los STOP 0x7B informados.

## Puerto serie: corrección de código separada

Se preparó `uart-coherence-fix-v1/86box-v5.2-uart-coherence.patch`, contra las fuentes v5.2 preservadas. Cancela el timeout al vaciar/cambiar el FIFO, impide que un callback obsoleto invente Data Ready, sincroniza estado/interrupciones al leer y corrige la ocupación del búfer circular al pasar por el final.

Las pruebas compilan las funciones originales y corregidas de UART/FIFO. El control original reproduce el bucle mediante recepción, reset FCR y timeout pendiente; no necesita simular una instrucción 486 fallida. La corrección pasó 29.765 comprobaciones con AddressSanitizer y UndefinedBehaviorSanitizer, incluidos tamaños/umbrales, vuelta del búfer, conservación de bytes, reset, DLAB, errores de línea e interrupciones. Temporizadores/PIC son dobles de prueba; no se simula todo el emulador ni la planificación del invitado. Esta secuencia demuestra un disparador posible, no cuál ocurrió primero en el arranque histórico.

El parche serie no forma parte de la ISO: modifica 86Box, no SERIAL.SYS. No se reemplazó `emulator52/86Box.exe`. Falta compilar 86Box completo con el parche y comprobar Microsoft/Logitech serie en una copia de la VM, con arranque, movimiento y botones. Resultados reproducibles en `uart-coherence-fix-v1/regression-results.json`.
