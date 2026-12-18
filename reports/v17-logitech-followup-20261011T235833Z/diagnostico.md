# Prueba con ratón Logitech serie

El usuario cambió Microsoft a Logitech; la configuración persistida muestra mouse_type=ltserial. El PID del emulador se conserva, pero los contadores pasaron de 88418 a 49296 y la barra retrocedió: evidencia compatible con reinicio del invitado al aplicar el cambio, no con salida espontánea del bucle anterior.

A las 19:57:27 America/New_York había ejecución de kernel y BOOTVID, sin muestras en Serial.sys. A las 19:58:38 volvió el mismo estado: las 24 muestras en Serial.sys/HAL, IRQL 23, COM1/base 0x3f8, recepción 1024/1024, estado leído 0x61 y animación en 276. Los contadores del shim retornaron exactamente a los del bloqueo anterior. No hay bugcheck; temporizador residente de 200 ms verificado; solo aparece System. Logs y CatRoot sin cambios.

Conclusión: cambiar la marca del ratón serie no evitó la reproducción del bloqueo. No permite concluir si la causa precisa es UART, conflicto de recursos, interacción del ratón o comportamiento del controlador. La siguiente prueba discriminante es arrancar sin ratón serie y sin COM1, preservando disco y configuración. No se hicieron cambios ni reinicios por parte del agente.
