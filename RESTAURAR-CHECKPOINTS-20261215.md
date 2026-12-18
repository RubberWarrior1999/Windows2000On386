# Mantenimiento de checkpoints, 15 de diciembre de 2026

Paquete independiente: `../WIN2000-XP-CHECKPOINT-CAS-20261215/`.
Leer `RESTAURAR.md`, `RESULTADO.md`, `CATALOG.csv` y `SEAL.json` de ese paquete.

No se retiraron checkpoints, archivos de evidencia ni objetos de las cadenas nativas. Los 16 JSON de XP seleccionados conservan sus rutas, bytes SHA-256 y fechas; solamente cambia la compresión transparente NTFS. Windows 2000 ya tenía comprimidos sus 221 manifiestos grandes revisados y no recibe nuevas operaciones de compresión.

Los respaldos de discos, sus padres y sus herramientas de restauración siguen siendo necesarios.
Windows 2000: consultar `documentation/maintenance-20261214-latest/RESTAURAR.md` y conservar `reports/performance-v59/storage/objects`, manifiestos CAS, cfg/NVR y base/deltas ISO.

Esta tarea no ejecuta Windows, no repite experimentos ni modifica certificados funcionales.
