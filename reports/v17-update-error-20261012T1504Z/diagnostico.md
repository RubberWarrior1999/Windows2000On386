# Error nuevo de update.exe en v17

12 de octubre de 2026, primera observación ~11:03 America/New_York. La barra de Registers components avanzó de ~40% a ~53%. Hay diálogo Program Error: update.exe generó errores y Windows cerrará el programa, creando un registro. No se pulsó OK. No hay BSOD visible. VM host PID 24344, ruta y hora de inicio verificadas.

Antes del error hubo avance: SETUPAPI 185100 -> 190968 bytes, instalación exitosa de varios componentes de streaming. SETUPACT añade RUNONCE -r returned exit code 1. SETUPUSP.LOG aparece e indica ejecución de update.exe versión 5.5.31.0 con /q /n /z /o. Ese log demuestra inicio, no finalización del Service Pack.

Dr. Watson creció de 11238 a 69392 bytes. Además del error antiguo TxfAux de dllhost PID348, conserva nueve bloques nuevos con C000001E y EIP 01072F51, 0107FA41 o 01087FA1, dentro de imágenes base 01000000 correspondientes a update.exe según sus listas de tareas. Algunas cabeceras App están vacías: las listas de procesos identifican update.exe, no se debe interpretar la cabecera vacía como ausencia de ejecutable. Son variantes o ejecuciones distintas; no deben contarse como nueve drivers nuevos ni nueve sitios diferentes.

El último bloque conservado: PID invitado 620 update.exe, TID 2C0, EIP 0107FA41, excepción C000001E, EAX=0, ECX=1, EDX=0110D7A0, EFLAGS=246. Bytes mostrados por Watson divididos por su decodificador antiguo: F0 0F B1 / 0A. Desensamblado correcto: F0 0F B1 0A = lock cmpxchg dword ptr [edx], ecx. Es una instrucción introducida en 486, no un error de falta de memoria ni un fallo de UART.

Se preservó /C515AE~1/UPDATE/UPDATE.EXE: 716000 bytes, SHA256 480bbbbd89d8275bacdd5cfce22d845785de61a1fbee787ebd2f67c54eaf3e21; ImageBase 01000000, SizeOfImage 12B000. RVA 7FA41 coincide exactamente con el contexto de Watson. No se recuperó un hash completo de la imagen residente histórica; no asumir identidad exacta de otras variantes a partir de este hash. Los sitios 72F51 y 87FA1 requieren preservar y validar sus respectivos ejecutables antes de generar guardias.

RAM viva preservada, no atómica. Verificador v17 confirma shim y temporizador de 200 ms residentes; LSASS activo, bugcheck en cero. Los procesos update.exe de los registros históricos ya no están en la lista activa de esta captura; sí está KB973685.EXE y varios msiexec.exe. Esto no prueba que las actualizaciones previas se completaran correctamente ni que Setup vaya a terminar sin intervención.

No hay referencias update.exe en la selección del constructor ni en el manifiesto compilado v17 revisados. La instrucción falló sin ser resuelta por el shim: existe una carencia de cobertura para al menos esa ejecución del instalador de actualizaciones. La cobertura de drivers SYS no incluía todos estos EXE. No atribuir todos los fallos anteriores de registro a este nuevo sitio.

## Plan mínimo de corrección
Conservar instalación y evidencias. Inventariar las variantes exactas de update.exe de USP5.1 y los paquetes ejecutados en esta fase; validar sus sitios CMPXCHG/XADD/BSWAP y rutas, con identidad, bytes, checksum/tamaño y relocaciones. Integrar selección EXE explícita al constructor y guardias, evitando matches por dirección absoluta compartida. Probar los sitios confirmados, CMPXCHG exitoso/fallido, registros/flags, atomicidad UP, fallos de memoria y páginas cruzadas; ejecutar regresión. Validar una nueva iteración sobre copia preservada del progreso. La reparación no se aplicó, y no se reinició ni modificó hardware/disco/ISO.

Reproducción offline: analyze_fault.py utiliza DRWTSN32.LOG.txt y el ejecutable preservado. address-identification.json, fault-summary.json, update-candidate-matches.json y preserved-files.json contienen direcciones, hashes y archivos. screen.jpg, guest-ram.bin, capture.json, runtime-v17.json y user.dmp preservan evidencia. El reloj 1992 de Watson pertenece al invitado; usar UTC del host para observaciones. Seguimiento automático permanece PAUSED.
