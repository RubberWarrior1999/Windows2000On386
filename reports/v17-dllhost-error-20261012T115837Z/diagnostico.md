# Error de dllhost durante configuración de COM+

Ventana observada: Program Error, dllhost.exe; Windows informa que cerrará el proceso y crea un registro. No hay BSOD visible. No se respondió al diálogo ni se cambió la VM.

Dr. Watson identifica dllhost.exe PID invitado 348, excepción 0xc000001e, EIP 0x6de8c060, función txfaux!WorkerQueueItem::QueueTo; la siguiente entrada de pila es comsvcs!Ordinal7. La fecha 1992 del registro corresponde al reloj del invitado, no a la hora real.

TxfAux.dll tiene base 0x6de80000; RVA 0xc060. El binario exacto del disco contiene F0 0F B1 11: lock cmpxchg dword ptr [ecx], edx. Dr. Watson muestra esos mismos bytes repartidos por su decodificación antigua defectuosa. Es otra instrucción CMPXCHG de 486 en la misma DLL ausente del catálogo v17, distinta del sitio previo MSDTC RVA 0xcb45. El registro incluye EAX=0, ECX=0x6dedc81c, EDX=0x244, EFLAGS=0x212.

SETUPERR.LOG creció de 1847 a 2118 bytes y registra COM+ 0x80080005 Server execution failed: no pudo llenar LocalComputer. La pila y el contexto respaldan un fallo directo de TxfAux al ejecutar CMPXCHG durante COM+, sin necesidad de atribuirlo solamente al fallo previo de MSDTC.

Se preservaron captura de ventana, RAM no atómica, registro de Watson redactado, user.dmp y DLL exacta. address-identification.json contiene hashes, contexto y desensamblado; analyze_dllhost.py reproduce la identificación a partir del registro preservado y el disco leído en rb.

Siguiente corrección propuesta: validar los sitios ejecutables de TxfAux y añadir cobertura con guardia de identidad/bytes/relocaciones al constructor; probar CMPXCHG exitoso y fallido, registros/flags, atomicidad UP, accesos inválidos y límites de página. Validar una nueva iteración sobre copia preservada. No se aplicaron parches ni reinicios. Llegar al escritorio no equivaldría a tener COM+ y MSDTC correctamente instalados.
