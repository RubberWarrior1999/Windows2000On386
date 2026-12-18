# Respaldos grandes de checkpoints deduplicados

Consultar `../WIN2000-XP-LARGE-BACKUP-CAS-20261215/RESTAURAR.md`, `CATALOG.json`, `RETIREMENT.json`, `SPACE-LEDGER.json` y `SEAL.json`.

Se conserva el contenido exacto de los respaldos archivados, no solo sus archivos extraídos. El catálogo de bases `RESPALDOS-BASES-CAS-20261215.json` identifica los archivos compartidos que deben permanecer intactos. Para un rollback, recuperar primero el contenedor exacto en un destino nuevo, comprobar su SHA-256 y seguir las dependencias nativas.

Windows 2000: se conservan el ZIP v63 y las capturas PAGEFILE base enumeradas. Los ZIP antiguos y gzip retirados se recuperan por su ID de catálogo, con bytes y fecha exactos. Los objetos de discos CAS, la referencia reparada, ISO, configuraciones y NVR no se retiran.

El mantenimiento de JSON anterior y sus documentos sellados no se modifican. No se ejecutan máquinas ni se renuevan sesiones de investigación.
