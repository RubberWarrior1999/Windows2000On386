# Limpieza y recuperación de medios Windows 2000

Petición del usuario del 14 de diciembre de 2026. La ejecución se inició el 15 de diciembre UTC. Se conserva el disco experimental más reciente y la ISO más reciente. Esta elección sustituye la conservación de los RAW anteriores. Se mantienen evidencias, manifiestos CAS y configuraciones.

Queda el disco reports/performance-v59/windows/v67-working/vm/disk.img, SHA-256 c6e3ad80ceedc6beda50b472ba9902131463cb8fc48e7d7001699e34ae50c7fb. La campaña run22 quedó incompleta por reinicios del anfitrión. La ISO v43 está en C:\Users\user\Downloads\Windows 2000 - 386 installer v43 experimental.iso, SHA-256 b7b54cff46ba4a757c3f65923e67b9084da9a66931fd0697750c20883269493e. No había otras ISO de Windows 2000 presentes.

La referencia reparada y cualificada tiene SHA-256 6bd3e45f15b5b9c783780dcdfd7a22d838772188804f3fbbf405b28485d1fc35. Conserva Autochk y animación. Su manifiesto es reports/performance-v59/v67-qualified-win32k-chain-native-stop-disk-CAS.json. El antiguo e0a86bbe conserva evidencia de un cluster WIN32K sobrante y se recupera por separado.

## Verificar sin crear discos

Desde C:\Users\user\Downloads\win2000-386-plan ejecutar

    python -B restore_qualified_v67.py
    python -B cleanup_media_v67_latest.py verify v65r2-consumer-b2
    python -B cleanup_media_v67_latest.py verify v62-native-resume

plan.json enumera los discos, SHA-256, tamaños, asignación física y manifiestos. sidecars.zip contiene cfg/NVR con hashes por entrada. Los bloques comprimidos de reports/performance-v59/storage/objects son imprescindibles. Mantenerlos junto con los manifiestos y perf_storage_v59.py, cleanup_media_v67_latest.py, cleanup_media_perf_v62.py y restore_qualified_v67.py.

## Restaurar ante una regresión

Primero verificar el archivo. Elegir una carpeta nueva y vacía. Para la referencia reparada ejecutar

    python -B restore_qualified_v67.py 'C:\Users\user\Downloads\win2000-386-plan\reports\performance-v59\recovered\qualified-v67\disk.img'

Para un RAW retirado usar el nombre case exacto de plan.json

    python -B cleanup_media_v67_latest.py restore v65r2-consumer-b2 'C:\Users\user\Downloads\win2000-386-plan\reports\performance-v59\recovered\v66-original\disk.img'

Los comandos reconstruyen una imagen dispersa, verifican cada bloque, el SHA completo y la lectura posterior. Extraen los sidecars exactos. Reservar el tamaño lógico del disco más 25 GB para recuperación. No sobrescribir el disco activo.

La configuración recuperada conserva las rutas históricas. Antes de arrancar, copiarla a una configuración de ejecución y adaptar hdd_01_fn a la imagen recuperada, así como las referencias de CD a la ISO v43. Mantener CPU, geometría, placa, memoria y NVR. No iniciar dos instancias sobre el mismo disco. Comparar cargas y configuraciones idénticas. La reconstrucción de bytes no constituye certificación de arranque o estabilidad.

## Recuperar ISO antiguas

Se mantiene el paquete independiente y los deltas de documentation/maintenance-20261203/recovery, con las revisiones 26, 31, 32, 33, 34, 35, 38, 39, 40, 41, 42 y 43. En esta limpieza se verifican hashes comprimidos y la reconstrucción independiente de v43. Los medios v1–v25 ya faltaban en el archivo histórico y su recuperación exacta sigue sin certificarse.

    python documentation/maintenance-20261203/iso_recovery.py list
    python documentation/maintenance-20261203/iso_recovery.py verify --revision 42
    python documentation/maintenance-20261203/iso_recovery.py restore --revision 42 --output 'C:\Users\user\Downloads\Windows2000-regeneradas\v42-recuperada.iso'

No regenerar medios salvo necesidad expresa. Para discos anteriores consultar documentation/maintenance-20261205-v62-cleanup/REGENERACION-Y-LIMPIEZA.md y su catálogo.

## Alcance y registro

Se retiran únicamente los disk.img anteriores de los bancos reports/performance-v59/windows. Se conservan PAGEFILE.raw, capturas, resultados negativos, fuentes y objetos CAS. Las imágenes del subproyecto DXTMSFT y otros sistemas operativos permanecen fuera de esta limpieza.

La eliminación usa un handle exclusivo, valida otra vez el hash y deja un asiento durable antes de marcar el archivo para eliminación. Si está abierto se registra como diferido. No se detienen máquinas ni procesos. removals.jsonl enumera retiros y result.json separa bytes lógicos, asignación física y variación libre del SSD, que incluye actividad de otros proyectos.

