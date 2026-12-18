# Animación de arranque de v16

Diagnóstico en lectura, PID 12488 iniciado el 11 de octubre de 2026 a las 15:55:32 America/New_York. Kernel v16 residente verificado. No se modificó, pausó, reinició ni cerró la VM.

El kernel configura la animación en RVA 0x1d1b6–0x1d1df: inicializa el DPC 0x80475f60 con rutina 0x8041cf4a y el temporizador 0x80476040 con período de 50 ms mediante KeSetTimerEx. La rutina dibuja dos segmentos con InbvBufferToScreenBlt y aumenta la posición en cuatro píxeles, módulo 640. La pila activa pasa por BOOTVID VidBufferToScreenBlt, la rutina de animación, la ejecución de temporizadores y el despachador DPC.

El muestreo en vivo durante 11,964 segundos obtuvo 120 observaciones. En 118 la PC estaba dentro de BOOTVID; en las 120 IRQL=2 y DpcRoutineActive=1. La cola DPC alterna entre cero y uno. Se observaron 117 avances completos de la posición: aproximadamente 9,78 actualizaciones por segundo, o 102,3 ms por actualización, frente al período solicitado de 50 ms. Son estimaciones a partir de muestreo no atómico, no una traza de cada entrada/salida del DPC. La animación sigue avanzando; no es un bucle inmóvil dentro de un píxel.

Las capturas separadas de RAM siguen mostrando únicamente System; LSASS y Setup no están creados. Los contadores del shim permanecen en 47 excepciones emuladas, 33 XADD, 12 CMPXCHG, dos INVLPG y cero native_fallback/CX8; el array de bugcheck permanece en cero. Los logs y CatRoot no cambiaron entre las observaciones 20:05:59Z y 20:07:34Z. Los cambios frente a las 19:14Z abarcan reinicios previos y no prueban progreso durante este arranque.

Conclusión: evidencia fuerte de monopolización del despacho DPC por la animación, que tarda aproximadamente el doble de su período y mantiene pendiente otra actualización. Esto impide o retrasa gravemente el avance de la inicialización ordinaria. No hay evidencia de una nueva instrucción 486 no soportada en esta ruta. El 100% de velocidad de 86Box no equivale a avance de Setup.

Siguiente corrección recomendada: reducir conservadoramente la frecuencia de la animación (por ejemplo a 500 ms) manteniendo el logo y la barra, mediante una iteración nueva y pruebas del cambio exacto. La recuperación inmediata alternativa es restaurar /noguiboot con la VM apagada. Ninguna de las dos se aplicó durante este diagnóstico. No se ha realizado un ensayo A/B para demostrar recuperación después de la corrección.

Reproducción: capture_startup.py PID etiqueta; check_lsass_runtime_v16.py etiqueta; inspect_v16_boot_stage.py etiqueta; inspect_v16_system_threads.py etiqueta; sample_bootvid_live.py etiqueta. El último comando produce live-bootvid-samples.json; animation-rate.json conserva el cálculo de los avances de posición. bootvid-comparison-corrected.json usa las direcciones KPCR correctas para actividad y profundidad DPC; el archivo anterior no debe usarse para esos dos campos.
