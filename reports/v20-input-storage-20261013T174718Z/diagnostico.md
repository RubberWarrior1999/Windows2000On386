# Ratón y arranque tras cambiar de placa

Observación: 13 de octubre de 2026. Auditoría del disco de control v19/SFC original, con ISO v20 configurada. El emulador estaba cerrado; no se arrancó ni se modificó el disco o la configuración. Datos reproducibles en `audit.json`, generados por `inspect_v20_input_storage.py`.

## Ratón: instalación incompleta confirmada para el dispositivo enumerado

La configuración guardada selecciona `mouse_type = logibus`. El registro de Windows contiene un dispositivo raíz `*PNP0F02`, descrito como MICROSOFT INPORT MOUSE, pero sin Service, ClassGUID ni Driver. La clave Services\inport existe vacía y SYSTEM32\DRIVERS\INPORT.SYS está ausente. MSMOUSE.INF asocia exactamente ese ID a Inp_Inst; esa sección requiere copiar INPORT.SYS y registrar el servicio inport, Start=1, Type=1, ErrorControl=1, Group=Pointer Port. Esa instalación no quedó realizada.

MOUCLASS.SYS, SERMOUSE.SYS e I8042PRT.SYS están presentes, con sus servicios Start=1. El ratón serie conserva ConfigFlags=0x420, cuyo significado no se ha usado para atribuir una causa sin validación adicional. No hay prueba actual de recepción de interrupciones ni movimiento, al estar cerrada la VM.

Las entradas y secciones de los ratones bus tradicionales (Bus_Inst / busmouse) están comentadas en MSMOUSE.INF. BUSMOUSE.SYS también falta. Esto es distinto del dispositivo InPort enumerado: instalar INPORT.SYS no demuestra que el Logitech bus emulado vaya a funcionar. Se debe confirmar el modelo, protocolo, puertos e IRQ y vincularlo al controlador correspondiente. No se puede afirmar una causa universal para todos los ratones a partir de esta lectura.

Corrección propuesta: resolver primero el dispositivo exacto mediante la instalación PnP/INF correspondiente (binario, servicio, asociación de dispositivo y recursos), conservar mouclass y comprobar interrupciones y movimiento. Si se elige PS/2, la placa debe tener puerto PS/2 de ratón real; cambiar el tipo de teclado no añade ese puerto. Para serie, revisar también puerto habilitado, asociación y el antecedente de UART antes de atribuirlo a Windows.

## STOP 0x7B: falta preparación para IDE PCI

En ControlSet001 y ControlSet002, intelide y pciide tienen Start=4. Sus archivos INTELIDE.SYS y PCIIDE.SYS no están instalados en SYSTEM32\DRIVERS. PCIIDEX.SYS sí está. No se encontraron asociaciones de IDE PCI pertinentes en CriticalDeviceDatabase. ATAPI.SYS y su servicio Start=0 están presentes, junto con los dispositivos ISA Standard IDE/ESDI.

Es una carencia confirmada que puede afectar al traslado de IDE ISA a IDE PCI. No demuestra el origen de los 0x7B informados. El usuario aclaró que también seleccionó controladores ISA16 en las placas con procesadores Pentium MMX, Pentium II OverDrive, Pentium II Xeon y VIA Cyrix III. Por tanto, atribuir el fallo únicamente a la ausencia de PCIIDE/INTELIDE fue prematuro. Faltan los modelos de placa/controlador y los parámetros o RAM de un fallo actual. El error 0x7B señala pérdida de acceso al volumen de arranque, no una instrucción ilegal por sí mismo.

La configuración actual usa ATC1762 / Am5x86, `hdc_1 = xtide_at_1ch`, dos discos en 0:0 y 0:1, y CD en 1:0. Antes se utilizaba ide_isa_2ch. La variante XT-IDE AT de un canal usa IDE ISA estándar en el código local de referencia; por tanto, ese cambio NO demuestra por sí solo una incompatibilidad del disco. Sí debe verificarse la disponibilidad del canal secundario del CD. En placas con IDE integrado, comprobar además conflictos con el controlador añadido y la geometría/traducción del BIOS.

Los binarios exactos de intelide.sys y pciide.sys están disponibles en SP4 reconstruido y en la auditoría preservada. La corrección para trasladar esta instalación debe incorporar los binarios apropiados, habilitar los servicios necesarios al arranque y sus asociaciones exactas de controlador; no basta con cambiar Start o copiar un SYS. No habilitar controladores de almacenamiento ajenos indiscriminadamente.

### Aclaración posterior del usuario: ISA16 sin desactivar IDE integrado

El usuario confirmó que solo seleccionó ISA16 en 86Box; no desactivó el IDE integrado en la BIOS. Esa selección no basta para demostrar que el IDE PCI de la placa quedó fuera de la ruta de arranque. La documentación oficial de almacenamiento de 86Box distingue las tarjetas añadidas del IDE integrado. El código local de referencia `server2003-sp2-audit/reports/hot433-storage/hdc.c`, de otra compilación, muestra que hdc_reset mantiene hdc_onboard_enabled=1 y añade tarjetas externas: es una referencia de arquitectura, no una verificación del estado de los chipsets de las placas fallidas en build 8000.

Un conflicto de puertos/IRQ o una enumeración del controlador integrado que exige PCIIDE/INTELIDE son hipótesis que deben probarse, no causas demostradas. La siguiente comparación debe mantener disco, kernel, RAM, geometría y orden de unidades, y cambiar solo la disponibilidad del IDE integrado frente al ISA añadido. No se ha realizado esa comparación ni se ha arrancado una VM cerrada.

Lectura adicional del disco auxiliar: BOOT.INI busca `signature(b985f73d)disk(1)rdisk(0)partition(1)\\WINNT.1`. La firma MBR del disco de Windows es efectivamente 0xb985f73d; la del auxiliar es 0x486. No se detectó una discrepancia de firma en la configuración conservada. Esto no verifica la enumeración efectiva del BIOS/Windows en las otras placas. MENU.LST encadena el sector de arranque de (hd0,0).

No se encontró en los informes una captura, RAM o parámetros de un 0x7B de esas pruebas. Referencia adicional: https://86box.readthedocs.io/en/latest/settings/storage.html.

## Validación pendiente

1. Identificar las placas que producen 0x7B y sus controladores, sin cambiar la fuente.
2. Preparar una copia preservada con la reparación específica de almacenamiento y entrada; conservar orden de discos y geometría.
3. Comprobar primero arranque y movimiento en la placa que ya arrancaba, después en una placa PCI elegida. Ante 0x7B, conservar pantalla, parámetros y RAM para determinar el dispositivo que no se monta.
4. Mantener separados los resultados del parche de instrucciones y los de instalación/configuración PnP. Los ensayos anteriores de aritmética del shim no validan ratones, IDE PCI ni portabilidad entre placas.

No se ha afirmado compatibilidad universal ni se ha aplicado una reparación en esta revisión.

Referencias primarias: [Microsoft: bugcheck 0x7B](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0x7b--inaccessible-boot-device), [86Box: dispositivos de entrada](https://86box.readthedocs.io/en/latest/settings/input.html). La evidencia específica procede del disco y registro locales, no de esos documentos generales.
