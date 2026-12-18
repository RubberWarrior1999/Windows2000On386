# SFC reemplazó el kernel v17 en el disco

12 de octubre de 2026, 22:02 America/New_York. La barra Saves settings avanzó de ~51% a ~60%. Sin diálogo o BSOD visible. Solo observación; VM sin pausar, cerrar, reiniciar ni modificar.

SETUPACT.LOG y SETUPERR.LOG registraron que ntoskrnl.exe no estaba firmado correctamente y fue restaurado a la versión Microsoft. Se verificó el archivo del disco FAT16 mediante rb: /WINNT.1/SYSTEM32/NTOSKRNL.EXE tiene 1691648 bytes y SHA256 84172dbd7e148dcf6e87c2e75e0c8716b3afcb6041b39802f63fd7fb67d7a152. Coincide exactamente con expanded/ntoskrnl.exe, binario original preservado, y difiere del kernel v17 de 3768576 bytes y SHA256 ad2416f1614d351e068e35334fe64288326cf02cb4e794ee293fd194b8d09f14. No es solo una advertencia textual: el kernel parcheado del disco fue reemplazado.

Nueva RAM en reports/v17-kernel-restoration-20261013T0202; check_lsass_runtime_v17.py confirma shim v17 y temporizador200ms residentes, LSASS activo, bugcheck cero. La sustitución del archivo no retira el kernel ya cargado de la sesión. LSASRV en disco sigue con SHA256 3ed3daa112dc19515c65d978bdc73b07340662a1dd0564ec8de9916006da10e6, nuestra versión de compatibilidad.

Implicación: el siguiente arranque normal podría cargar el kernel original sin la compatibilidad386 necesaria. Hace falta corregir el kernel del disco antes del siguiente arranque. No se escribió sobre la imagen abierta. Conservar el progreso y, cuando se autorice una intervención, preparar un procedimiento offline sobre copia preservada para restaurar el kernel v17 y revisar los archivos de respaldo/restauración usados por SFC, sin desactivar a ciegas la validación. Considerar el reinicio automático al finalizar Setup; no esperar que el kernel original pueda arrancar correctamente en el386. No se aplicó ninguna corrección ni se detuvo el invitado.

Evidencia: disk.json con logs comparados, kernel-disk-check.json con hashes, copia del kernel recuperado, screen.jpg, observation.json, y la captura RAM/verificación citadas. Lecturas vivas no atómicas; los hashes y la identidad de la referencia preservada permiten reproducir el hallazgo.
