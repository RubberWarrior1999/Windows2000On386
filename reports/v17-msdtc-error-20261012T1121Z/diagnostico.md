# Error MSDTC de v17

Primera observación: 2026-10-12 07:20 America/New_York.

Diálogo msdtc.exe - Application Error: excepción 0xc000001e en 0x6de8cb45. No BSOD visible. No se pulsó OK ni se modificó/reinició la VM.

SETUPACT confirma que terminó la copia de componentes. COMSETUP registró DLL de MSDTC y lanzó msdtc -install -silentinstall. La captura RAM no es atómica; las dos lecturas tienen hashes distintos. El verificador confirma shim v17 residente, LSASS activo y bugcheck en cero.

La causa y la DLL de la dirección del error aún no se han identificado. El código de excepción por sí solo no demuestra una instrucción de 486. Los contadores acumulados del shim tampoco identifican la causa.

Siguiente paso recomendado: resolver 0x6de8cb45 en la lista de módulos de msdtc.exe (PID invitado 536, page directory 0x13da000), recuperar contexto de excepción de la RAM preservada y desensamblar el binario exacto. Contrastar bytes, relocaciones y guardias del shim antes de proponer un parche; validar el mínimo cambio offline y en copia preservada.

Se pausó la automatización conservando configuración por diálogo que espera interacción. VM dejada en su estado.

## Dirección identificada

La lista de módulos PEB/Ldr de msdtc.exe en la RAM preservada identifica TxfAux.Dll, base 0x6de80000, tamaño de imagen 0x64000. Dirección del diálogo 0x6de8cb45 = RVA 0xcb45. Bytes f0 0f b1 11: `lock cmpxchg dword ptr [ecx], edx`. Los 32 bytes leídos en RAM coinciden exactamente con el archivo /WINNT.1/SYSTEM32/TXFAUX.DLL. SHA256 2d17a1984c2ee23d52ffeb2a405d7eb65984230befa09562d0d2324dc48ecee4; checksum PE 0x6ecf5.

CMPXCHG es posterior al 386 y necesita la emulación del shim. TxfAux.dll no aparece en ninguno de los ocho catálogos consumidos por build_kernel_386.py para v17. Esto identifica un hueco de cobertura para el sitio ejecutado; aún no se recuperó el contexto completo de registros de la excepción.

Recomendación: validar los sitios alcanzables de este binario exacto y añadir cobertura por identidad/bytes para este CMPXCHG, con pruebas de éxito/fallo, flags, atomicidad UP y fallos de memoria antes de construir una nueva versión. No se aplicó ningún cambio a la VM o al disco. Reproducción: ejecutar identify_address.py en este directorio (RAM preservada y disco v17 en lectura rb).
