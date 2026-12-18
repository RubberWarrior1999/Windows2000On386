# Limpieza de Windows 2000 y restauración

La limpieza anterior del banco Windows 2000 retiró seis RAW antiguos y conservó reports/performance-v59/windows/v67-working/vm/disk.img y la ISO v43. El registro original está en documentation/maintenance-20261214-latest/result.json. Suma 13.593.968.640 bytes lógicos retirados y 4.552.347.648 bytes de asignación física NTFS de los archivos eliminados. Ese ahorro corresponde a la limpieza anterior y no debe contabilizarse de nuevo.

La respuesta inicial de este chat se basó en un inventario anterior y quedó corregida tras revisar el estado actual. La auditoría posterior está en documentation/maintenance-20261215-audit/VERIFY.json y RESULTADO.md. Comprobó el RAW conservado, la ISO, los sidecars de configuración y la reconstrucción completa por flujo de los seis discos retirados desde los objetos CAS. No genera discos ni arranca máquinas.

La guía detallada de recuperación está en documentation/maintenance-20261214-latest/RESTAURAR.md. Conservar los objetos comprimidos en reports/performance-v59/storage/objects, los manifiestos CAS, sidecars.zip, qualified-fallback.json, perf_storage_v59.py, cleanup_media_v67_latest.py, cleanup_media_perf_v62.py y restore_qualified_v67.py.

Desde la carpeta del proyecto se puede verificar un disco sin restaurarlo con

    python -B cleanup_media_v67_latest.py verify v65r2-consumer-b2

Para la referencia reparada, ejecutar

    python -B restore_qualified_v67.py

La guía explica cómo restaurar a una carpeta nueva sin sobrescribir el disco activo, con comprobación de bloques, hash completo y cfg/NVR. La configuración recuperada conserva rutas históricas y requiere preparar una configuración de ejecución que apunte al disco restaurado antes de arrancar. La referencia reparada y el disco experimental actual tienen estados de certificación distintos. La campaña run22 del disco actual quedó incompleta.

El disco único del subproyecto DXTMSFT corresponde a la investigación transversal Server 2003 y se conserva. Los archivos .dsk pequeños extraídos de CAB son recursos de software y no imágenes de máquinas virtuales.
