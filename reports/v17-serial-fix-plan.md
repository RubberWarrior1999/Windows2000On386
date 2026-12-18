# Compatibilidad con ratones serie: diagnóstico y corrección pendiente

El cambio de Microsoft serie a Logitech serie reprodujo el bucle. Con Logitech de bus, la observación de 2026-10-12 00:02:49 UTC ya muestra smss.exe, csrss.exe y winlogon.exe activos, pantalla gráfica turquesa y ejecución en win32k.sys. El shim y el temporizador de 200 ms siguen verificados; no hay bugcheck. Esta comparación apunta a la ruta serie, pero todavía no identifica el defecto preciso ni demuestra una reparación de esa ruta.

## Evidencia a conservar

- Capturas Microsoft: v17-stuck-check-20261011T235205Z y v17-serial-confirm-20261011T235349Z.
- Capturas Logitech serie: v17-logitech-check-20261011T235723Z y v17-logitech-followup-20261011T235833Z.
- Capturas Logitech de bus: v17-logibus-check-20261012T000018Z, v17-logibus-followup-20261012T000129Z y v17-logibus-confirm-20261012T000244Z.
- En el bloqueo: IRQ/IRQL serie, base 0x3f8, LSR observado 0x61, búfer de recepción 1024/1024 y animación inmóvil en 276. Se ejecutan lecturas y saltos, no una nueva excepción de instrucción no soportada.

## Cómo resolverlo sin exigir ratón de bus

1. Reproducir en una copia separada preservando el intento que ya superó el arranque. Registrar lecturas/escrituras de RBR, LSR, LCR, IER, IIR/FCR y MCR en COM1; incluir IRQ, modo FIFO, DLAB, divisor y bytes que inyecta el ratón. Determinar si cada lectura retira realmente un byte y si DLAB está desactivado.
2. Separar origen: comparar 386 parcheado y 486 con kernel sin parche en la misma configuración UART, además de Microsoft y Logitech serie. No comparar solo marcas, porque ambas usan la ruta que falló. Revisar conflictos de puertos/IRQ y el estado real de la UART de la placa actual.
3. Si falla la emulación UART, corregir 86Box y validar retirada de bytes, estado Data Ready, interrupciones y cadencia del dispositivo. Eso no justificaría modificar Windows para ocultarlo. Si una secuencia de inicialización del invitado deja la UART mal configurada, localizar el primer desvío y corregir su causa; comprobar también efectos anteriores del shim, sin asumir que quedan descartados por no haber una excepción nueva.
4. Si se necesita endurecer Serial.sys, limitar cualquier recuperación a un estado patológico demostrado y conservar recepción, errores, sincronización y entrega de bytes. Simplemente salir del ISR o desactivar IRQ permanentemente puede ocultar el bloqueo y dejar inutilizable el ratón. No aplicar esa solución como parche general.
5. Pruebas offline con UART simulada: FIFO vacío/lleno, recepción sostenida, identificación del ratón, DLAB, errores de línea, interrupciones pendientes, búfer del SO lleno y recuperación. Pruebas de integración con ambas marcas serie, 386 y 486, arranque, movimiento y botones. La aceptación requiere arranque y ratón funcional, sin pérdidas silenciosas ni bucles.

El código público de UART es una referencia útil para el comportamiento esperado: https://github.com/86Box/86Box/blob/master/src/device/serial.c . La rama master no se ha equiparado a los bytes exactos del ejecutable 5.2 build 8000 utilizado; no constituye por sí sola prueba de su defecto. No se aplicó ningún cambio al emulador, Serial.sys, la ISO ni la configuración durante este diagnóstico.
