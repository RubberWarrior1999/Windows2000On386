# Revisión de registro de componentes v17 — 12 de octubre de 2026

## Resultado
La instalación sigue en Registers components (~40% visual). Installs Start menu items está completado. No hay diálogo visible ni BSOD. La captura de RAM confirma el shim v17 y temporizador de 200 ms residentes, LSASS activo y cinco campos de bugcheck en cero. La captura no es atómica y no reconstruye el estado histórico de cada fallo.

MOFCOMP.LOG avanzó de 460 a 1620 bytes: WMI.mof, secrcw32.mof, dsprov.mof, msi.mof y archivos de contadores, hasta CimWin32.MFL. SETUPERR.LOG permanece en 2299 bytes desde la observación 09:39. Dr. Watson conserva el mismo registro de dllhost.exe PID 348 / C000001E de TxfAux; no contiene una nueva excepción de ir41_32.ax ni WMI. No debe confundirse ese registro previo con un fallo nuevo.

## ir41_32.ax
Binario exacto instalado: Intel Indeo Video 4.5, versión 4.51.16.03; 848384 bytes; SHA256 847ed19a9e2a319dcfb2a6fa7d63c21620a7cf5b0949ef1e81ae8ddd20cc2ea9; ImageBase 647E0000, checksum D574E. SETUPERR informa DllRegisterServer -> 8007000E (E_OUTOFMEMORY: no se pudo asignar la memoria necesaria).

Se recorrieron 271 instrucciones desde DllRegisterServer RVA 5980. Primero comprueba una clase COM; luego salta al registro común RVA 56F2E. La función escribe claves/valores y crea objetos COM. Propaga HRESULT de CoCreateInstance y métodos indirectos de interfaces; transforma errores Win32 de RegCreateKeyA/RegSetValueA/RegSetValueExA en HRESULT mediante OR 80070000. Por tanto el código puede originarse en varias llamadas; no se localizó cuál devolvió el 14/8007000E durante la ejecución histórica.

No se hallaron XADD, CMPXCHG, BSWAP ni CMPXCHG8B en este recorrido directo. Esto no audita llamadas indirectas, dependencias externas ni todas las rutas del códec. No existe nueva dirección de excepción que permita afirmar que este fallo fue una instrucción 486. Tampoco prueba agotamiento de los 32 MiB físicos: faltan el contexto y el estado de asignación/commit del instante del error.

## WMI
1. 80041002 = WBEM_E_NOT_FOUND. El log busca instancias WMIBinaryMofResource y RuntimeBinaryMofsAdded/Deleted. La ausencia durante creación inicial no demuestra por sí sola corrupción. No se debe ocultar el error ni declararlo benigno definitivamente sin validar después.
2. WMIPROV registra ausencia de recurso binario para services.exe, atapi.sys y disk.sys. Los PE exactos extraídos no contienen MOFDATA: sus tipos de recurso son [6,16], [16] y [16], respectivamente. Esto respalda el fallo de búsqueda del recurso, sin evidencia de instrucción inválida en esas operaciones. wmicore.dll sí contiene MOFDATA; su consulta de instancia ausente es un caso distinto.
3. Fallo concreto de proveedor LDAP: Microsoft|DSLDAPClassProvider|V1.0, CoGetClassObject -> 80040154 (Class not registered), derivado 80041013 (provider load failure). El log dice que continúa sin las clases aportadas por ese proveedor.
4. dsprov.mof declara CLSID {1EF94880-01A8-11d2-A90B-00AA00BF3363}; el GUID está en dsprov.dll, RVA 1A1B0. Esa clase no aparece en SOFTWARE\Classes\CLSID del hive de disco leído; secuencias 280/280. Los controles de DirectShow sí tienen InprocServer32 -> quartz.dll. El hive en disco puede retrasarse respecto al registro vivo, pero coincide con el error COM registrado.
5. DllRegisterServer de dsprov.dll RVA 1720: recorrido directo de 259 instrucciones sin candidatos XADD/CMPXCHG/BSWAP/CMPXCHG8B. No equivale a prueba completa ni a evidencia de ejecución del registro. La DLL exacta, hash y recursos están en analysis.json.
6. WMIPROV añade Impersonation failed - Access denied. No hay pila ni vínculo probado con el error de seguridad previo o TxfAux; requiere validación posterior de permisos/proveedores.

## Relación e impacto
No hay prueba de una causa común entre el códec y WMI. Los errores de TxfAux/DTC/COM+ anteriores no demuestran que causen estos dos fallos. Se confirma registro fallido del códec y carga fallida del proveedor LDAP, con instalación todavía en curso. No se puede garantizar que ambos se arreglen solos ni que bloqueen el escritorio.

## Próximo paso recomendado
Permitir que Setup continúe y conservar el disco. Tras terminar o quedar esperando, revisar qué registros siguen ausentes. Para Indeo, comprobar recursos/commit y la ruta de registro DirectShow y repetir el registro de forma controlada, conservando el resultado exacto. Para LDAP, validar dsprov.dll y sus dependencias, registrar su clase y comprobar después el proveedor/MOF; revisar acceso/impersonación por separado. Si el registro produce una excepción, conservar contexto y resolver DLL/instrucción antes de ampliar el shim. No reconstruir todo el repositorio WMI ni parchear opcodes a ciegas. Esas acciones de reparación no se ejecutaron en esta revisión.

## Reproducción y evidencia
- inspect_v17_registration_errors.py en la raíz: FAT16 rb, extracción exacta, logs redactados, imports/recursos y recorrido directo de registro del códec.
- check_com_registry.py en este directorio: lectura de claves COM seleccionadas del SOFTWARE de la imagen, sin montar ni escribir.
- analysis.json, ir41-registration-disassembly.json, dsprov-registration-static.json, selected-com-registry.json; binarios exactos conservados.
- RAM: reports/v17-registration-runtime-20261012T1346Z, capture.json y runtime-v17.json. Capturas de memoria vivas no atómicas.
- snapshot más reciente: reports/v17-watch-20261012T134734Z/disk.json. followup-snapshot.json enlaza esa lectura.
- sources.json: fuentes oficiales para los códigos. El reloj del invitado muestra 1992; las horas reales son las UTC del host.

Solo observación. Sin entradas al invitado, reinicio, parches, cambios de hardware ni modificación del disco. Automatización conserva estado PAUSED.
