# Limpieza y regeneración — 4 de diciembre de 2026

Resultado de esta continuación: eliminados 13 discos adicionales en dos pasadas (11 + 2), con 29.453.598.720 bytes lógicos. Las ISO antiguas ya habían sido retiradas; se mantiene únicamente v43. La última pasada no dejó archivos diferidos y comprobó los hashes de ambos medios conservados. No se interpreta la variación del espacio libre del anfitrión como ahorro exclusivo de esta limpieza.

Alcance: medios de Windows 2000 de este proyecto. La elección vigente de AGENTS.md conserva el último checkpoint FUNCIONAL Am386, no un experimento posterior sin validar. No se borran medios de NT4, XP, Server 2003 u otros proyectos; tampoco fuentes, binarios Strict, ROM de prueba, informes, volcados diagnósticos ni paquetes de recuperación.

## Medios conservados

| Medio | Ruta desde Downloads | SHA-256 esperado |
|---|---|---|
| ISO v43 | `Windows 2000 - 386 installer v43 experimental.iso` | `b7b54cff46ba4a757c3f65923e67b9084da9a66931fd0697750c20883269493e` |
| Disco funcional Am386 | `win2000-386-plan/reports/performance-v58/protected-am386-explorer/disk.img` | `832ec9db058ea049ccbea594c7442a6104cdfeceb21ff6b6bfec23d05f581d88` |

Conservar también `86box.cfg`, `nvr` y los certificados junto al disco. Las pruebas futuras deben escribir en una copia independiente, nunca en este checkpoint.

`RECUPERACION-VERIFICADA.txt` y `MILESTONE-VERIFIED.json` documentan el hito de Explorer. El disco procede de una parada del emulador, no de un apagado limpio ni de una suspensión reanudable; arrancar una copia requiere validar la recuperación en frío. Esta selección no certifica estabilidad prolongada.

## ISO: recuperación exacta

La [guía anterior](../maintenance-20261203/REGENERACION.md) documenta los constructores, padres y límites de reconstrucción. Su paquete permite recuperar las revisiones v26, v31–v35 y v38–v43. Conservar íntegra la carpeta `maintenance-20261203`, especialmente `iso_recovery.py`, `recovery/manifest.json`, la base comprimida y las diferencias.

Desde PowerShell, en `C:\Users\user\Downloads\win2000-386-plan`:

```powershell
python .\documentation\maintenance-20261203\iso_recovery.py list
python .\documentation\maintenance-20261203\iso_recovery.py verify --revision 43
python .\documentation\maintenance-20261203\iso_recovery.py restore --revision 42 --output 'C:\Users\user\Downloads\Windows2000-regeneradas\v42-recuperada.iso'
```

La recuperación rechaza sobrescrituras y verifica el hash. No se recrean ISO durante esta limpieza. Las revisiones anteriores ausentes del paquete no adquieren una garantía de recuperación por este documento.

## Discos: reconstrucción de experimentos

Los estados mutables descartados no son todos recuperables byte por byte. Para repetir un experimento se necesita una copia nueva del checkpoint conservado, su configuración y los insumos/plan de esa prueba; eso reconstruye el laboratorio inicial, no su estado final ni sus medidas. Los manifiestos CAS existentes pueden permitir recuperación exacta solamente donde se hayan archivado y verificado todos sus bloques.

Para DXTMSFT se conservan `reports/atomic-contracts-v61/DXTMSFT/reproduction-v62/manifest.json`, las fuentes archivadas y `guest-inputs`. El manifiesto identifica cada archivo por SHA-256. Los planes y resultados permanecen en `DXTMSFT/windows-frequency` y `reports/v62-dxt-windows-protected-am386-r3`.

Procedimiento DXTMSFT para una repetición futura explícita:

1. Verificar el hash del checkpoint y los archivos archivados del manifiesto v62.
2. Crear un directorio nuevo y vacío bajo `reports/atomic-contracts-v61/DXTMSFT/windows-frequency`. Copiar allí el disco, `86box.cfg` y `nvr`; `compressed_lab_copy_v62.py:compressed_copy` proporciona copia comprimida independiente y comprobada. Nunca sobrescribir un directorio anterior para hacer funcionar un preparador.
3. Adaptar la ruta de salida de `dxt_windows_frequency_v61.py:prepare_v58` a ese directorio. Usar la sonda y DLL de `reproduction-v62/guest-inputs` verificadas, no recompilarlas y atribuirles los hashes históricos. Actualizar la ruta HDD de la configuración y mantenerla sin ISO montada.
4. Instalar la sonda en la entrada B43PROBE.EXE existente de Inicio y la DLL instrumentada en `/WINNT.1/SYSTEM32/DXTMSFT.DLL` y `/WINNT.1/SYSTEM32/DLLCACHE/DXTMSFT.DLL`, utilizando el instalador FAT16 existente. Registrar cambios y hashes en un plan nuevo.
5. Ejecutar con 86Box y un nombre de resultado nuevo, sin ventanas visibles. Los preparadores históricos contienen rutas fijas: revisarlas antes de ejecutarlos. Revalidar memoria, COW, rutas y frecuencias; los certificados anteriores no certifican la repetición ni autorizan integrar los nueve bytes potenciales.

## Registro de eliminación

`reports/performance-v59/cleanup/plan.json` conserva el plan inicial. `removals.jsonl` registra tamaño, SHA-256 y evidencias relacionadas antes de cada eliminación, y una segunda entrada REMOVED tras finalizarla. Los archivos `pass-*.json` separan cada ejecución. No atribuir a esta continuación las eliminaciones ya registradas anteriormente.

El script `cleanup_perf_media_v59.py` valida el ámbito resuelto de cada ruta, verifica ambos medios conservados y exige un identificador exclusivo de Windows antes de borrar cada disco. Los experimentos v59 sin resultado detenido y los archivos abiertos se difieren. La elección de retención sustituye expresamente la anterior de v47.

La opción explícita `--retire-incomplete` permite retirar también preparaciones incompletas sin `result.json`, conforme a la solicitud de dejar un único disco. Sigue exigiendo apertura exclusiva: no detiene emuladores ni borra archivos en uso. La ausencia de resultado no se transforma en una prueba PASS; el journal conserva el plan y anota esta opción.

El resumen `verificacion.json` de esta carpeta reflejará el inventario final, los hashes comprobados, las eliminaciones registradas y cualquier medio pendiente. Los tamaños lógicos no equivalen a espacio físico liberado cuando intervienen compresión NTFS o archivos dispersos.

`verify_cleanup.py` permite repetir el inventario y la comprobación de ambos medios sin borrar nada. `archive-verification.json` registra la comprobación actual de los 38 archivos DXTMSFT y de los 12 archivos de recuperación de ISO. Además se reconstruyó el flujo v43 con `verify --revision 43` sin guardar otra ISO; las pruebas completas de las demás revisiones constan en el manifiesto histórico.
