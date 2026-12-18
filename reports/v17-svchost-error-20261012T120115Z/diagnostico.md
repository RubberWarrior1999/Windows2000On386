# Nuevo error de svchost

Observado a las 08:01 locales del 12 de octubre: svchost.exe Application Error, código 0xc000001e, dirección 0x6de8cb45. Detrás permanece Program Error de dllhost; Setup está en Installing Components. No BSOD visible. No se enviaron entradas ni se cambió la VM.

La dirección coincide exactamente con el fallo previo de MSDTC, confirmado en RAM como TxfAux.dll base 0x6de80000 + RVA 0xcb45. Se volvió a leer la DLL exacta del disco en rb: mismo SHA256 2d17a1984c2ee23d52ffeb2a405d7eb65984230befa09562d0d2324dc48ecee4, bytes F0 0F B1 11, lock cmpxchg dword ptr [ecx], edx. Es una instrucción de 486 ausente de la cobertura v17 para esa DLL.

Límite: no se recuperó el contexto completo ni la lista de módulos del svchost que mostró el diálogo. En la captura actual quedan svchost PID328 (sin módulo cubriendo esa dirección) y PID292 (PEB/página no presente en lectura); el PID360 anterior ya no aparece en la lista activa. No se asigna por ello un servicio específico. DrWtsn32.log y user.dmp siguen siendo los del dllhost PID348, por hash y contenido, y no constituyen un nuevo volcado de svchost. La atribución a TxfAux en este svchost está fuertemente respaldada por dirección/código y binario coincidentes, pero falta confirmación independiente de su mapeo cargado.

Se conservaron captura, RAM no atómica, registro y volcado disponibles. Resident shim v17 verificado, LSASS activo, bugcheck cero; logs y CatRoot sin cambios desde el snapshot previo. El sistema no tiene una BSOD, pero varios componentes de servicios han fallado y no debe considerarse una instalación sana aunque continúe.

Plan: incluir los sitios validados de TxfAux con guardias exactas, probar flags/registros/atomicidad UP/fallos de memoria y validarlo en una copia preservada. Corregir después los componentes que quedaron incompletos. No se aplicó ninguna corrección ni se reinició.
