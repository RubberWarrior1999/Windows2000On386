# Bucle serie v17: causa inmediata confirmada

Investigación del 11 de octubre de 2026, aproximadamente 20:11–20:23 America/New_York. Se utilizó una copia independiente de v16 con el kernel v17 de 200 ms y Microsoft serie. La instalación principal v17 no se reinició ni modificó. La copia de diagnóstico PID 17048 se cerró después de preservar evidencia; el PID principal 24344 continúa activo.

## Hallazgo

El bloqueo se reproduce con un estado inconsistente de la UART COM1 emulada por 86Box 5.2 build 8000: LSR=0x61 anuncia Data Ready, mientras el FIFO receptor está vacío (start=end=0, empty=1, full=0, ready=0). FIFO habilitado, umbral 1, LCR=2, DLAB desactivado, divisor 96, puerto 0x3f8, IRQ4. No se trata de leer por error el divisor.

El controlador Serial.sys lee el puerto de datos, recibe cero y vuelve a consultar LSR. Como Data Ready permanece activo, repite indefinidamente dentro del ISR. Los 24 PC muestreados pertenecen a Serial.sys o HAL; IRQL=23; solamente System había arrancado en la copia. El búfer del controlador contiene 1024/1024 bytes, todos cero. No hay bugcheck ni excepción de instrucción no soportada en las muestras. La animación permanece en 276. Coincide con las capturas anteriores de Microsoft y Logitech serie.

La estructura del host se identificó mediante base de puerto, tipo/instancia y puntero bidireccional serial_t <-> serial_device_t, no mediante una coincidencia de bytes aislada. La incoherencia persistió durante más de un minuto de muestreo; las lecturas individuales no son atómicas.

## Contraste con los bytes exactos del emulador

Ejecutable SHA256: 3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9.

- serial_read: RVA 0x36c560. La ruta FIFO llama fifo_read_evt en RVA 0x4b4050 y depende de eventos del FIFO para actualizar LSR. Una lectura del FIFO ya vacío devuelve cero sin emitir una transición a vacío; por tanto no limpia el Data Ready inconsistente.
- Callback del temporizador de timeout: RVA 0x36c110. Su prefijo establece LSR bit0 sin comprobar si el FIFO está vacío. Esto es una vía concreta capaz de crear el estado problemático.
- serial_write: RVA 0x36cba0. El control offline de una transición simple de no-FIFO a FIFO sí limpió Data Ready; esa transición sola NO reprodujo el fallo y no se presenta como causa.

Se ejecutaron instrucciones del ejecutable exacto en Unicorn x64, con funciones de temporizador y actualización PIC sustituidas por retornos. Cinco escenarios, 5000 lecturas de datos: FIFO con byte válido, FIFO vacío con Data Ready falso, recepción no-FIFO, DLAB seleccionado y transición simple de modo. El caso patológico devolvió cero 1000 veces y conservó LSR=0x61; el caso normal consumió 0x4d y terminó en LSR=0x60. Se ejecutó también el prefijo real del callback de timeout: establece Data Ready aun con FIFO vacío. Son pruebas del mecanismo, no una reproducción completa de la planificación de temporizadores.

## Límite de la conclusión

Está confirmado el estado erróneo del hardware emulado y por qué mantiene atrapado a Windows. No se capturó la primera escritura/evento que lo origina: que el callback de timeout pueda producirlo no demuestra que haya sido el disparador de este arranque. El código admite otras vías para alterar LSR, que deben contrastarse con una traza de puertos/temporizadores antes de señalar una secuencia inicial única. No se atribuye el bloqueo a CMPXCHG, XADD o BSWAP ni se descarta de forma universal cualquier defecto previo del parche.

## Corrección recomendada

Corregir la coherencia del modelo UART: Data Ready debe reflejar datos realmente disponibles en el modo activo; impedir que un timeout de FIFO vacío lo invente y asegurar recuperación de una señal obsoleta al leer. Validar además cancelación/reset de temporizadores, FIFO con datos, errores de línea, recepción sostenida, interrupciones, ambos ratones serie y arranque/movimiento/botones. Esto requiere una iteración de emulador probada; no se modificaron el ejecutable, Serial.sys, el kernel, la ISO ni el hardware de la VM principal en esta investigación. No hace falta imponer un ratón de bus como requisito del parche de Windows por este hallazgo específico.

## Evidencia y reproducción

- `reports/serial-diag-host-stalled/host-uart.json`: estado real del host y FIFO.
- `reports/serial-diag-timeline-first/uart-timeline.json`: persistencia del estado y PC del invitado.
- `reports/serial-diag-stalled/{capture.json,guest-ram.bin,runtime-v17.json,serial-wait.json}`: RAM, registros, shim y bucle del invitado.
- `receive-buffer.json`: histograma de los 1024 bytes recibidos.
- `offline-uart-tests.json`: resultados del código ejecutado offline.
- Desde la raíz del proyecto: `python test_host_uart_pathology.py` (usa las dependencias Python locales y preserva el hash exacto del ejecutable). No accede a la VM.
- `clone.json`: procedencia de la copia; el disco v16 se verificó con SHA256 f7b7d8f1506a7a1acc6dac5fe21f178dbded5580e8c3e6d22a4b59d1c57da871.

Referencia de código oficial utilizada para interpretar estructuras y funciones: https://github.com/86Box/86Box/blob/v5.2/src/device/serial.c y https://github.com/86Box/86Box/blob/v5.2/src/utils/fifo.c . La comprobación de comportamiento se hizo sobre el binario local, no suponiendo que master fuera equivalente.

Al terminar, la VM principal tiene System, smss, csrss, winlogon, services, lsass, svchost y setup activos, shim y período de 200 ms verificados, bugcheck en cero. Las cuatro bases de CatRoot cambiaron frente a la observación anterior. Evidencia: `reports/v17-main-after-serial-diagnosis` y `reports/v17-watch-20261012T002048Z/disk.json`. La captura visual estuvo ocluida por otra ventana: no se afirma una pantalla exacta nueva. La instalación no se declara terminada.
