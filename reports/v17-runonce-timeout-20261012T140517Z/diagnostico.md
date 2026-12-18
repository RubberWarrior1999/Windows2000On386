# Timeout de RunOnce en SETUPAPI.DLL v17

Se identificó el mensaje exacto 0xF255 en la tabla de mensajes de SETUPAPI.DLL, string RVA 0x813F0. El texto se registra exclusivamente cuando MsgWaitForMultipleObjectsEx devuelve WAIT_TIMEOUT (0x102), llamada en RVA 0x4424C y comprobación en RVA 0x4426B. ImageBase preferida 0x77880000.

El límite no es un valor fijo para todos los casos. La función RVA 0x440A5 abre HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce, obtiene el número de valores mediante RegQueryInfoKeyW y suma cinco. Si la consulta falla usa cinco. Para valores calculados entre 1 y 20 espera valor * 120000 ms (dos minutos por unidad); fuera de ese intervalo usa 0x249F00 = 2400000 ms = 40 minutos. Para N entradas iniciales válidas: min((N+5)*2,40) minutos.

Así, el máximo es 40 minutos del reloj del invitado. El tiempo de pared del host puede diferir con emulación lenta. El log conserva 0xF255 pero no 0xF256, que habría impreso el número calculado de entradas. No se recuperó el argumento de espera exacto de esa llamada histórica. La búsqueda en RAM guardada a 13:46 UTC de la dirección de retorno y todos los argumentos constantes no produjo una coincidencia validada. Por tanto no se afirma que esta ejecución esperó exactamente 40 minutos.

La rama posterior cierra los handles de proceso e hilo; no llama TerminateProcess en el camino del timeout. El mensaje no prueba que RunOnce o su trabajo hayan terminado. Observaciones anteriores comprobaron que MOFCOMP avanzó después.

SHA256 binario exacto: 1d0a6e9d062a51e71eaae93d776746823834f5c518096d340f2b332fc059a23d

Evidencia: SETUPAPI.DLL, xrefs.json, message-context.json, wait-setup-context.json, runonce-log-excerpts.txt, saved-wait-arguments.json. Solo lectura de imagen y capturas guardadas, sin entradas al invitado ni cambios a la VM.
