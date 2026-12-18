# Barra de tareas finales aparentemente inmóvil

Revisión del 12 de octubre, aproximadamente 08:13–08:17 America/New_York. VM exacta v17 PID24344, ruta y hora de inicio verificadas. Solo observación; no se enviaron entradas ni se pausó o reinició la VM.

La primera pantalla mostraba Performing Final Tasks / Installs Start menu items con barra vacía. Inicialmente los logs no cambiaban respecto de 08:04. La RAM a las 08:13 identifica el hilo invitado PID336/TID536 de setup.exe ejecutando SETUPAPI y KERNEL32: StringTableAddString, CompareStringW y otras rutinas de procesamiento de cadenas/INF. No todos los hilos estaban en espera: un hilo de Setup estaba ejecutándose (estado2). Los nombres basados en exportaciones cercanas son orientativos para las funciones internas.

Una captura posterior a las 08:15 muestra otros PC y otro nivel de pila. La recuperación completa de la lista de módulos en esa segunda RAM falló por página no residente; no se inventó esa pila. El verificador v17 confirmó el shim residente y LSASS activo; bugcheck cero. Las capturas son no atómicas y no indican pausa.

La comparación posterior de disco confirma avance efectivo: SETUPACT.LOG 56357→88851 bytes, SETUPAPI.LOG 181528→182272 y REPAIR/SETUP.LOG 146625→146679. Hay copia de ks.sys desde sp4.cab, limpieza de archivos y nuevas advertencias de confianza/firma 0x800b0003 para ie.inf, msoe50.inf y wab50.inf. SETUPERR.LOG no cambió en esta comparación. Se registran también intentos de borrar archivos ausentes; no se atribuye a esos mensajes un bloqueo.

La última pantalla sigue en Installs Start menu items pero ahora muestra un segmento azul inicial. Esto refuta un congelamiento total durante el intervalo observado. La explicación respaldada es que Setup realiza procesamiento interno de INF/cadenas/archivos que la barra refleja de forma limitada. No se ha demostrado un bucle infinito ni una nueva excepción. Los fallos previos de TxfAux, COM+ y MSDTC siguen pendientes; no se asegura que las etapas siguientes terminen correctamente.

Evidencia: capture.json, guest-ram.bin, runtime-v17.json, final-tasks-analysis.json, inspect_final_tasks.py y screen.jpg. La segunda captura y el snapshot se indican en observation.json.
