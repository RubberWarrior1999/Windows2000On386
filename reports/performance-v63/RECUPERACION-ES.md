# Recuperación de Windows 2000 Performance v63

Fecha de trabajo: 5 de diciembre de 2026. La investigación v63 parte de v62 r7. No crea ni promueve una ISO nueva.

## Referencias que se conservan

La ISO vigente sigue siendo `C:\Users\user\Downloads\Windows 2000 - 386 installer v43 experimental.iso`, SHA-256 `b7b54cff46ba4a757c3f65923e67b9084da9a66931fd0697750c20883269493e`.

El único RAW persistente elegido por el usuario sigue siendo `reports/performance-v59/windows/v62-native-resume/vm/disk.img`, SHA-256 `71bd4ea06c53a3ea1a15dc2a3d25f5565853a21fe7e484c7ee5938adee266ba3`. Está protegido contra escritura. Nunca conectarlo directamente a una VM.

Los procedimientos de regeneración de ISO permanecen en `documentation/maintenance-20261205-v62-cleanup/REGENERACION-Y-LIMPIEZA.md` y `documentation/maintenance-20261203/iso_recovery.py`. Conservar sus paquetes y deltas; no sustituirlos con este suplemento. Las versiones Strict y los perfiles superiores no se modifican.

## Recuperar un ensayo v63

Se conservan cinco manifiestos en `reports/performance-v59`, con sus bloques deduplicados en `storage/objects`:

- `v63-ring3-b1-disk-CAS.json`: primer arranque, prioridad normal.
- `v63-ring3-b2-disk-CAS.json`: segundo arranque, prioridad normal.
- `v63-ring3-high-b3-disk-CAS.json`: primer arranque HIGH.
- `v63-ring3-high-b4-disk-CAS.json`: segundo arranque HIGH, calibración PIT después del benchmark.
- `v63-profile-b1-disk-CAS.json`: perfilado de Windows con el ejecutable instrumentado, sin mediciones de rendimiento del huésped.

Cada manifiesto contiene SHA-256, longitud y bloques de la imagen completa. El RAW se retira únicamente después de verificar el flujo CAS completo y volver a calcular el hash del RAW mediante un handle exclusivo. Los recibos `retirement*.json` de cada caso acreditan la retirada efectiva. Si no existen, no asumir que se haya borrado nada.

Desde la raíz del proyecto, recuperar a una ruta NUEVA:

```powershell
@'
from perf_storage_v59 import OUT, materialize, verify_manifest
manifest = OUT/'v63-ring3-high-b4-disk-CAS.json'
verify_manifest(manifest)
materialize(manifest, OUT/'recovered/v63-high-b4/disk.img')
'@ | python -
```

Copiar después `86box.cfg` y `nvr` del caso correspondiente en `reports/performance-v59/windows`. Comprobar SHA-256 y que todos los discos de la configuración apunten a la copia recuperada. No conectar la ISO ni el checkpoint protegido. Estos CAS son estados finales de ensayo detenidos coherentemente, no apagados limpios certificados. Para repetir desde el mismo estado inicial usar el CAS funcional v62, no un CAS final de v63.

Los gzip `v63-*-RAM.gz` y `v63-*-PAGEFILE.gz` se mantienen junto a los manifiestos. Las trazas se comprimen sin filtrar y se verifican por descompresión completa. Los objetos CAS y estos gzip son dependencias de recuperación, no archivos prescindibles por carecer de extensión RAW.

## Repetir el microbenchmark

Se preservan `build_ring3_perf_v63.py`, `ring3_bench_perf_v63.c`, `ring3_fragments_v63.h`, el EXE y `ring3/build.json`. Este último identifica compilador, argumentos, imports y la consulta Z3 del contexto completo. El constructor rechaza un destino existente: reconstruir en una copia de trabajo o en una carpeta de revisión nueva; no sobrescribir los recibos.

`run_ring3_perf_v63.py` permite números de ensayo nuevos. Por ejemplo, desde una sesión autorizada para crear escritorios privados:

```powershell
python run_ring3_perf_v63.py 5 --high
python run_ring3_perf_v63.py 6 --high
python analyze_ring3_perf_v63.py 5 6 --high --name high-boots-5-6
```

Cada preparador recupera una copia nueva del CAS v62 y rechaza carpetas existentes. No mezclar esos resultados con prioridad normal ni con mediciones del perfilador. El instrumento PIT se construye con `build_clock_pit_v63.py`; los artefactos realmente probados son los de `PIT-calibration/attempt03`. El cliente carga el driver por SCM nativo en la copia experimental y lo ejecuta después de terminar todas las ventanas del benchmark.

El perfilador probado está en `profiler-r2/86Box.exe`, SHA-256 `4192a3a5773afc418c1a004a6539dc73effdd18b7eddade1b6b6d3f8d88ffd1d`. La revisión 1 se conserva como prototipo sin certificación. `observer-calibration/qualification.json` vincula la revisión 2 con la ROM privada, CPU, PIT y #UD. El piloto de Windows usa `run_profile_perf_v63.py`, `profile_workload_perf_v63.c` y sus fixtures. Para una repetición hay que asignar carpetas/etiquetas nuevas en una copia del preparador: el piloto actual está fijado a `v63-profile-b1` y rechaza reutilizarlo.

Los lectores utilizan el núcleo NT5 exacto. No sustituirlos por offsets de XP, NT4 o Server 2003. Los sitios de HAL en INIT no son espacio permanente. Los contratos abiertos de los candidatos no se convierten en certificados al recuperar sus imágenes.

## Continuación sin duplicar trabajo

El corpus v63 está en `reports/performance-v63/corpus`. La base v62 no se modifica. Conservar su SQLite, recibos, inventario y máximos retenidos; un timeout nuevo no invalida descubrimientos anteriores. La caché de valores y los lemas solo aceleran el prefiltrado: cada contexto necesita su propia prueba de registros, flags, memoria y entradas.

La retirada de los cinco RAW temporales se ejecuta con `retire_trials_perf_v63.py` después de cerrar las VM y verificar las evidencias. No elimina otros discos ni las fuentes de regeneración.
