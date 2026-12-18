# Recuperación y limpieza de Windows 2000 Performance v62

Decisión explícita del usuario del 5 de diciembre de 2026: conservar un único
disco RAW, el checkpoint funcional Am386 v62, aunque r6 sea un ensayo más reciente.
Esta decisión sustituye la retención RAW de v58 y de la evidencia v59 de NTOSKRNL
v19. Sus estados exactos siguen recuperables desde CAS; no se borran sus pruebas.

## Medios conservados

| Medio | Ruta | SHA-256 |
|---|---|---|
| ISO vigente v43 | `C:\Users\user\Downloads\Windows 2000 - 386 installer v43 experimental.iso` | `b7b54cff46ba4a757c3f65923e67b9084da9a66931fd0697750c20883269493e` |
| Checkpoint funcional Am386 v62 | `C:\Users\user\Downloads\win2000-386-plan\reports\performance-v59\windows\v62-native-resume\vm\disk.img` | `71bd4ea06c53a3ea1a15dc2a3d25f5565853a21fe7e484c7ee5938adee266ba3` |

La única ISO de Windows 2000 presente al iniciar esta limpieza ya era v43.
No existe una ISO promovida v62. El checkpoint v62 es un hito funcional con
gráficos/aplicaciones PASS y trece sitios VGA, no una certificación completa de
estabilidad: no acredita apagado limpio ni SFC inicializado antes de la carga.
No se cambian sus bytes, Strict, los componentes fuente ni medios de otros sistemas.

## Regenerar una ISO ante una regresión

Python estándar, sin red, invitado ni QEMU. Conservar juntos el script
`documentation/maintenance-20261203/iso_recovery.py` y todo su directorio `recovery`.
La base v43 comprimida es independiente de la ISO activa; las otras revisiones
se recuperan mediante deltas de sectores. Esta limpieza verifica nuevamente
los archivos comprimidos y la reconstrucción completa por tamaño y SHA-256.

```powershell
python 'C:\Users\user\Downloads\win2000-386-plan\documentation\maintenance-20261203\iso_recovery.py' list
python 'C:\Users\user\Downloads\win2000-386-plan\documentation\maintenance-20261203\iso_recovery.py' verify --revision 42
python 'C:\Users\user\Downloads\win2000-386-plan\documentation\maintenance-20261203\iso_recovery.py' restore --revision 42 --output 'C:\Users\user\Downloads\Windows2000-regeneradas\Windows 2000 v42 recuperada.iso'
Get-FileHash -Algorithm SHA256 -LiteralPath 'C:\Users\user\Downloads\Windows2000-regeneradas\Windows 2000 v42 recuperada.iso'
```

Para recuperar la vigente, utilizar `--revision 43` y una ruta de salida nueva.
Nunca sobrescribir la ISO vigente. Revisiones de recuperación exacta disponibles:
26, 31, 32, 33, 34, 35, 38, 39, 40, 41, 42 y 43. Las v1–v25 ya faltaban antes
del archivo original y su recuperación exacta no está certificada. No inventar
medios para revisiones experimentales que nunca produjeron una ISO.

Para construir una revisión nueva desde fuentes, consultar la guía anterior
`documentation/maintenance-20261203/REGENERACION.md`, `iso-build-lineage.json`,
`source-index.json` y `environment.json`. v43 deriva de v41, no de v42.
Los constructores históricos no son idempotentes: utilizar un entorno aislado,
restaurar los padres por hash y escribir una salida nueva. No ejecutar un
preparador antiguo sobre el checkpoint ni borrar directorios fuente para forzarlo.
Un binario reconstruido diferente requiere identidad y validación nuevas.

## Recuperar un disco retirado o clonar el checkpoint

El catálogo `plan.json` identifica cada RAW, su tamaño y SHA-256, el manifiesto
CAS exacto y su hash, y las configuraciones/NVR. Los bloques comprimidos se
conservan en `reports/performance-v59/storage/objects`; no son una caché desechable.
Conservar también `perf_storage_v59.py`, este script y `vm-sidecars.zip`.
No mover manifiestos/CAS sin adaptar sus rutas absolutas y volver a validarlos.

Ejemplo para recuperar la evidencia de persistencia de NTOSKRNL v19:

```powershell
python 'C:\Users\user\Downloads\win2000-386-plan\cleanup_media_perf_v62.py' verify-disk --case am386-combined-resume
python 'C:\Users\user\Downloads\win2000-386-plan\cleanup_media_perf_v62.py' restore-disk --case am386-combined-resume --output 'C:\Users\user\Downloads\win2000-386-plan\reports\performance-v59\recovered\v19-investigacion\disk.img'
```

Para v58 usar `--case protected-am386-explorer`; para r6, `--case v62-pilots-r6`;
para una copia del checkpoint conservado, `--case v62-native-resume`.
Se rechazan salidas existentes; el directorio debe estar vacío. La recuperación
verifica bloques, SHA completo y lectura posterior, y copia cfg/NVR desde el
archivo verificado. La salida debe quedar bajo `reports/performance-v59`.
Reservar 2,3 GB lógicos para un RAW y al menos 2 GiB libres adicionales.

Antes de arrancar una copia: verificar su hash, revisar `hdd_01_fn` y todas las
referencias de disco/CD de su cfg para que apunten únicamente a copias independientes,
conservar geometría, CPU, placa y NVR, y usar el harness privado sin ventanas.
Las configuraciones históricas pueden apuntar a medios ya retirados; regenerarlos
explícitamente cuando sean indispensables. No ejecutar preparadores antiguos que
esperan RAW v58/v59 sin restaurarlos primero a una ruta nueva y adaptar las rutas.

## Comparación, evidencia y contabilidad

Ante una regresión, identificar primero hashes y versión, recuperar el estado
previo en una carpeta nueva y comparar bajo la misma configuración y carga.
Conservar por separado certificación funcional, persistencia en disco y atestación
del kernel en RAM. La restauración de bytes no demuestra estabilidad ni autoriza
promoción de candidatos con contratos abiertos. Conservar resultados y paquetes
de fuentes v60/v61/v62, incluida `reports/performance-v62/sources-and-results.zip`.

`iso-verification.json` contiene la verificación actual de las 12 ISO archivadas.
`plan.json` contiene las identidades de los 21 discos y su recuperación.
`removals.jsonl` registra cada retiro con hash bajo un handle exclusivo y evidencia
durable previa al borrado. `result.json` distingue bytes lógicos retirados,
asignación NTFS de esos archivos y diferencia de espacio libre del volumen
(esta última puede variar por actividad ajena). Nunca se contabilizan objetos CAS
conservados como espacio liberado. Los discos abiertos se difieren sin matar procesos.

No se borran archivos .DSK/.IMA de fuentes o controladores por su extensión.
Los medios de NT4, XP, Server 2003 y Windows 9x quedan fuera de alcance.
