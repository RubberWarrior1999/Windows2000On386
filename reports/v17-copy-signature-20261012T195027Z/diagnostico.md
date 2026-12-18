# Fallos de copia a DLLCACHE: comprobación de instrucciones 486

Observación del 12 de octubre de 2026, 15:50 America/New_York. Lectura FAT16 en rb; no se montó ni modificó el disco, ni se ejecutaron DLL del invitado.

Los únicos 683 bytes nuevos de SETUPAPI.LOG desde la observación anterior contienen tres intentos de copia a DLLCACHE: fp4amsft.dll, fp4awel.dll y fpmmc.dll. Cada intento registra "No signature was present in the subject." seguido de "Install failed, attempting to restore original files." Se conservó el fragmento exacto en reports/v17-watch-20261012T194641Z/log-append.json.

La tabla de mensajes del KERNEL32.DLL instalado identifica el texto exacto como 0x800B0100 (TRUST_E_NOSIGNATURE). SETUPAPI.DLL contiene el segundo mensaje, ID 0xF287. Es evidencia directa de un rechazo en la verificación de firma durante la copia; no es el código de excepción de instrucción ilegal que vimos en update.exe.

Dr. Watson permanece en 69392 bytes, SHA256 7d8ec1692a0cf93614213eb25d84146795fc15f3595272d78231c6e1e903f23f: idéntico al registro preservado tras las excepciones históricas de update.exe. SETUPERR.LOG sigue en 2299 bytes y SETUPACT.LOG en 109743. No hay un nuevo contexto de excepción, dirección o instrucción asociado a estas tres copias. La última captura visual muestra Saves settings ~33%, sin diálogo ni BSOD. No se tomó una nueva captura RAM en esta comprobación porque no apareció un nuevo fallo de ejecución que contextualizar.

Los tres destinos y sus temporales ya no figuran en el directorio FAT de la captura actual. Por ello no se puede asignarles un hash ni desensamblar esos bytes históricos desde esos nombres. Se preservaron los módulos instalados de la ruta de verificación, sus hashes, imports y tablas de mensajes. La lista de instrucciones obtenida mediante barrido lineal es exploratoria y no demuestra cobertura completa ni ejecución de rutas.

Conclusión: el fallo documentado es falta de firma válida durante la copia. No hay evidencia para atribuirlo a CMPXCHG/XADD/BSWAP ni a otra instrucción 486. Tampoco se demuestra qué impidió resolver una firma válida: archivo sin firmar, catálogo inaplicable o problema de validación son posibilidades pendientes. La copia no implica ejecutar el código de la DLL de destino; una incompatibilidad propia de esa DLL no se deduce de este log. La ausencia de un nuevo Watson no prueba por sí sola que jamás existiera una excepción manejada, pero no hay datos que la respalden aquí.

Siguiente paso si se decide reparar: conservar la instalación, recuperar las versiones exactas desde los medios/paquetes, comprobar hashes y pertenencia a FP4.CAT mediante un verificador compatible y revisar política/ruta de confianza. No desactivar firmas ni añadir parches de instrucciones basándose solo en estos mensajes. No se aplicó ningún cambio.

Reproducible: inspect_v17_copy_signature_failures.py preserva en un directorio único los módulos, mensajes y logs redactados; analysis.json enumera hashes y archivos. Las lecturas en vivo no son atómicas.
