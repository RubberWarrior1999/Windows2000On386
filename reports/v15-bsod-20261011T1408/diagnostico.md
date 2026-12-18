# BSOD v15 en AFD.SYS

Observado el 11 de octubre de 2026, 10:08 America/New_York. Solo lectura; VM conservada en BSOD.

STOP 0x0000001E (0xC000001D, 0xFEC5266D, 0xFF0311B4, 0).
AFD base 0xFEC41000; RVA 0x1166D; bytes `f0 0f b1 11`: `lock cmpxchg dword ptr [ecx],edx`.
Es una instrucción no disponible en el 386. El fallo anterior de v14 era otra instrucción: XADD en RVA 0x125E6.

El shim residente v15 se verificó byte a byte. AFD cargado tiene el checksum 132230 y tamaño cargado 122880; el PE tiene SizeOfImage 118880. Sus bytes coinciden con el binario SHA256 5c43ba799e6e07d46a195241bdd27d0b35290b0d493047632fa3207e9b566560. No se trata de haber arrancado el kernel viejo o de otra variante del driver.

La instrucción estaba en la auditoría original como `linear-candidate`, sin relocaciones. El filtro de v15 la excluyó por alcanzabilidad indirecta/no resuelta. No hay entrada en el catálogo validado ni en el manifiesto compilado. La ejecución actual prueba que el sitio es código alcanzado y deja confirmada una omisión de cobertura.

AFD tiene 278 candidatos: v15 admitió 238 y dejó 40 no resueltos. Antes de otra iteración conviene revisar los 40 con sus funciones y rutas indirectas, conservando las guardas de identidad y bytes. La presencia de este fallo no autoriza convertir todos los candidatos de datos en instrucciones. El nuevo caso debe probarse con CMPXCHG correcto/fallido, flags, registros, fallos de memoria y entrada real por #UD.

Los catálogos permanecen intactos respecto a la observación anterior. SETUPERR.LOG no añadió esta excepción de kernel; el código se obtuvo de pantalla y RAM. SCESETUP.LOG conserva las configuraciones completadas en v15; la instalación se detuvo en red y no está terminada.

Evidencia: capture.json, guest-ram.bin, runtime-v15.json, afd-fault.json y observation.json, en este directorio. No se cambió el disco, no se reinició y no se aplicó un parche nuevo durante este diagnóstico.
