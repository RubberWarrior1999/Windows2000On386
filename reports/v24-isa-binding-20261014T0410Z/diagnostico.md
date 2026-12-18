# Arranque PCI y dispositivos de entrada de Windows 2000

## Resultado comprobado

La copia v24 llegó al escritorio en la Supermicro 370SLM, con CPU VIA Cyrix III Samuel y ratón Microsoft InPort. Antes, la misma placa con Mendocino producía STOP 0x7B. El usuario también confirmó que Samuel arrancó tras la primera corrección. Son dos CPU en la misma placa; no se ha validado todavía este arreglo en todas las placas.

## Dos vinculaciones ausentes

1. El controlador PCI y los controladores IDE estaban cargados, pero no tenían dispositivos asociados. Faltaba `Control\CriticalDeviceDatabase\*pnp0a03`, con `Service=PCI` y la clase System. Al añadirla en ambos ControlSets, Windows enumeró PCI, creó los canales IDE y pudo montar el disco de arranque. Esta prueba conserva el kernel, HAL y binarios de los controladores.
2. Después, el puente Intel 82371AB/EB (PCI VEN_8086 DEV_7110) aparecía sin servicio asociado. InPort y teclado tenían controladores de clase conectados, pero carecían de recursos. Sus nodos presentaban 12 en el campo de problema derivado de la estructura NT5; la interpretación coincide con CM_PROB_NORMAL_CONFLICT. Al añadir `pci#cc_0601` y `pci#cc_0602`, con `Service=isapnp`, se vinculó el puente ISA. Estos identificadores ya aparecen en el HardwareIdsDatabase original de Microsoft, no se dedujeron de patrones de instrucciones.

## Evidencia antes y después

- Antes: `reports/v24-inport-devices-20261014T0412Z/device-nodes.json`. Teclado e InPort: campo de problema 12, lista de recursos nula. El puente DEV_7110 carecía de servicio. La estructura se validó mediante nombres Unicode, enlaces padre/hijo y referencias inversas entre PDO y nodo.
- Después: `reports/v24-isa-devices-20261014T0417Z/device-nodes.json`. El puente usa isapnp. Teclado e InPort tienen campo de problema 0 y listas de recursos asignadas.
- `reports/v24-isa-host-20261014T0417Z/host-inport.json`: dispositivo InPort en 0x23C, IRQ5, control 0x0A, interrupciones de datos habilitadas. El temporizador no está habilitado porque el dispositivo está en modo de interrupción por datos, no por temporizador.
- Observación de ventana: escritorio de Windows 2000; sin STOP 0x7B ni aviso de fecha. Captura de RAM en vivo, no atómica, conservada comprimida con SHA256 en capture.json.

La respuesta física del ratón y del teclado está pendiente de confirmación del usuario. No se declara una reparación completa del ratón solo por la carga de los controladores.

## Cambios y preservación

Se añadieron cuatro valores para el bus PCI y ocho para ISA/EISA, repartidos entre ControlSet001 y ControlSet002. Cada etapa conserva el SYSTEM anterior y copias de los rangos de disco que permite restaurar. Se comprobó semánticamente que no cambiaron otros valores del registro, se validó el checksum del hive y se comparó SHA256 de los bytes de disco fuera de los rangos permitidos. El respaldo v23 no se modificó.

La ISO v25 incorpora las mismas vinculaciones en HIVESYS.INF y sus clases en TXTSETUP.SIF. Se verificaron las vistas ISO9660 y Joliet, todos los demás archivos y la imagen de arranque. Kernel y CAB permanecen idénticos a v24. No se ha ejecutado una instalación nueva completa desde v25.

Esto no modifica el emulador ni arregla el antiguo problema del UART de los ratones serie. Tampoco demuestra compatibilidad con todas las placas o instrucciones.
