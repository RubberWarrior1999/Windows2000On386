# v21: STOP 0x7B en Supermicro 370SLM / Celeron Mendocino

Observación del 13 de octubre de 2026, aproximadamente 14:50 America/New_York. La instancia visible era `Windows 2000 - compatibility v21 - 86Box 5.2 [build 8000]`, PID 30468, iniciada a las 14:46:20, con el ejecutable y la carpeta v21 previstos. Se dejó en la pantalla azul; no hubo reinicio ni entrada al invitado.

## Evidencia

- Pantalla: `STOP: 0x0000007B (0xF741B84C, 0xC0000034, 0x00000000, 0x00000000)`, `INACCESSIBLE_BOOT_DEVICE`.
- Se guardó RAM de 128 MiB mediante lectura del proceso; dos lecturas consecutivas dieron el mismo SHA-256. El PC estaba detenido en `0x803A5B8D`, instrucción `HLT`, durante las 24 muestras.
- El primer parámetro apunta a una `UNICODE_STRING` válida. Su contenido es `\ArcName\scsi(0)disk(1)rdisk(0)partition(1)`. El código `0xC0000034` significa `STATUS_OBJECT_NAME_NOT_FOUND`: esa ruta de dispositivo no estaba disponible para el núcleo.
- `BOOT.INI` solicita `signature(b985f73d)disk(1)rdisk(0)partition(1)\WINNT.1`; la firma MBR del disco Windows es exactamente `0xB985F73D`. La firma del disco auxiliar es `0x00000486`. El problema no es una discrepancia simple entre esa firma y `BOOT.INI`.
- En la RAM también aparece `\ArcName\multi(0)disk(0)rdisk(0)partition(1)`, pero no hay una ruta equivalente para el disco Windows. La presencia de un texto en RAM no prueba por sí sola que su enlace de objetos estuviera activo; la ruta concreta del parámetro 1 sí fue la que falló.
- La configuración actual cambió a placa `s370slm`, Celeron Mendocino 533 MHz, ratón PS/2 y `hdc_1 = xtide_at_1ch`. El disco auxiliar está en IDE 0:0 y Windows en IDE 0:1; la ISO v21 está configurada en IDE 1:0.
- El hive SYSTEM actual conserva `atapi`, `pciide` e `intelide` con `Start=0` en los dos ControlSet, y los tres archivos existen en el disco. Están las asociaciones críticas para IDE Intel, IDE PCI genérico y canales ATAPI. La ausencia simple de PCIIDE/INTELIDE, que motivó v21, ya está descartada.

## Interpretación y siguiente prueba

El núcleo cargó, pero durante la inicialización no encontró el dispositivo ARC del disco Windows. Es un fallo de enumeración o acceso al disco en esta combinación de placa, controlador y ruta de arranque. **No es una excepción por instrucción de CPU 486**; el 0x7B no identifica una instrucción ilegal.

No hay evidencia suficiente para escoger entre una colisión IDE integrado/XT-IDE, detección BIOS del disco esclavo o una diferencia en cómo el controlador PCI/ISA expone los canales a ATAPI. La siguiente prueba controlada es copiar esta instalación y su configuración, conservar esta BSOD, seleccionar el IDE PCI propio de la 370SLM (`ide_pci`) en la copia, detectar ambos discos en BIOS y comparar el arranque. Si el 0x7B persiste, hay que identificar el PCI ID efectivo y seguir el inicio de INTELIDE/ATAPI antes de modificar controladores o `BOOT.INI`. La ISO v21 no se modificó durante este diagnóstico.

Evidencia reproducible: `capture.json`, `guest-ram.bin`, `ram-analysis.json`, `hive-readback.json`, `BOOT.INI.txt`, `inspect_hive.py` y `analyze_stop7b_ram.py` en esta carpeta. Las capturas en vivo no son atómicas en general, aunque las dos lecturas de esta RAM coincidieron.

Referencias: [Microsoft, Bug Check 0x7B](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0x7b--inaccessible-boot-device), [Microsoft, NTSTATUS 0xC0000034](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55).
