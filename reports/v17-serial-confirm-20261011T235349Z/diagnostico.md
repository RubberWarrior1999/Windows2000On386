# v17: bloqueo del arranque en recepción serie

Se observaron dos capturas de la misma instancia 24344 (inicio 2026-10-11 19:31:59 America/New_York), a las 19:52:10 y 19:53:53. Las 48 muestras de PC quedaron en Serial.sys o HAL, dentro de la lectura/recepción serie. IRQL fue 23 en ambas capturas; la extensión de dispositivo 0xff0cd0f8 contiene base de puerto 0x3f8. El código residente consulta 0x3fd y recibe por 0x3f8. Hay retornos y ramas dentro del manejador: no se trata de una sola instrucción detenida.

El código muestra que el desplazamiento 0xf0 de la extensión es el conteo de recepción y 0x104 la capacidad; ambos contienen 0x400. El camino de búfer lleno sigue recibiendo. En una muestra inmediatamente posterior al retorno de la lectura de estado, EAX contiene 0x61, con el bit de datos disponibles presente. Esto es compatible con una recepción que no se vacía o se repone continuamente; no se ha identificado todavía la causa exacta dentro de la UART o del ratón emulado.

La posición de animación quedó en 276 y los doce contadores del shim permanecieron idénticos: ud_count=88418, XADD=58887, CMPXCHG=27595, INVLPG=1936; native_fallback, native_page_fault y CX8 en cero. Los registros de instalación y CatRoot no cambiaron respecto de la última observación. Solo aparece System, aún sin LSASS/Setup. No hay bugcheck, y el parche residente y su período de 200 ms siguen verificados.

Conclusión: existe evidencia fuerte de que el arranque está retenido por el manejador de recepción de COM1. No hay evidencia de una nueva excepción por instrucción de 486 durante este intervalo. Se conserva la hipótesis de incompatibilidad/configuración UART o ratón serie, sin atribuir causalidad definitiva al hardware, a la placa ni al parche de animación.

Prueba siguiente recomendada: conservar el disco actual y ensayar un arranque con ratón serie y COM1 temporalmente desactivados en la configuración del emulador; comparar si se abandona el ISR y aparecen SMSS/LSASS/Setup. Si no cambia, continuar con estado interno de UART y recursos IRQ/puertos. No se hicieron cambios de hardware, disco, RAM, controladores ni reinicios durante este diagnóstico.

Evidencia reproducible: capture.json, guest-ram.bin, runtime-v17.json, boot-stage.json y serial-wait.json en los directorios v17-stuck-check-20261011T235205Z y v17-serial-confirm-20261011T235349Z; lectura FAT16 en v17-watch-20261011T235318Z/disk.json. Inspectores: capture_startup.py, check_lsass_runtime_v17.py, inspect_v17_boot_stage.py e inspect_v17_serial_wait.py. Las lecturas en vivo no son atómicas.
