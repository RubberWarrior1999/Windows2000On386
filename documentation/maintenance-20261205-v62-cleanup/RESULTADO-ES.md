# Limpieza completada de Windows 2000 Performance v62

El 5 de diciembre de 2026 se retiraron los 20 discos RAW antiguos, después de documentar la recuperación y comprobar sus hashes completos contra CAS. No hubo archivos diferidos ni procesos detenidos. La auditoría final confirma un solo RAW y una sola ISO de Windows 2000.

Se conservan la ISO vigente v43 y el checkpoint funcional Am386 v62 elegido explícitamente por el usuario, `reports/performance-v59/windows/v62-native-resume/vm/disk.img`. Ambos mantienen sus SHA-256. El RAW quedó de solo lectura y con un marcador de protección; las pruebas futuras deben utilizar copias independientes. Este cambio de retención no promueve el checkpoint a Strict ni certifica estabilidad completa.

Los archivos retirados sumaban 45.313.228.800 bytes lógicos (42,20 GiB), con 15.052.070.912 bytes asignados en disco (14,02 GiB). El espacio libre del volumen aumentó 17.214.136.320 bytes durante la operación; esa diferencia incluye actividad ajena y no se atribuye íntegramente a esta limpieza.

Ya existía una sola ISO de Windows 2000 al comenzar: no fue necesario borrar ninguna ISO adicional. Las doce revisiones archivadas —v26, v31, v32, v33, v34, v35, v38, v39, v40, v41, v42 y v43— superaron nuevamente la reconstrucción por flujo, tamaño y SHA-256, incluida la base comprimida v43 independiente de la ISO activa.

Los estados exactos de v58, de la investigación v59 de persistencia de NTOSKRNL v19, de los perfiles 486 y de los ensayos v60/v62 siguen recuperables desde los CAS verificados. Se conservan sus manifiestos, bloques comprimidos, resultados, configuración y NVR. La configuración y los 28 archivos NVR del Am386 v62 coinciden con su certificado funcional. El paquete de fuentes y resultados v62 mantiene su hash original. No se modificaron binarios Strict, fuentes de los parches ni medios de otros sistemas operativos.

Consultar [la guía de regeneración](REGENERACION-Y-LIMPIEZA.md) antes de recuperar medios o ejecutar preparadores históricos. No eliminar los paquetes de recuperación como si fueran cachés.

Evidencia local:

- `plan.json`: identidades y recuperación de los 21 RAW iniciales.
- `iso-verification.json`: reconstrucción verificada de las doce ISO archivadas.
- `vm-sidecars.zip`: configuraciones y NVR verificadas.
- `removals.jsonl`: comprobación bajo acceso exclusivo y recibo de cada eliminación.
- `result.json` y `final-audit.json`: inventario final, hashes y contabilidad del espacio.
- `checkpoint-assets-verification.json` y `retained-checkpoint.json`: identidad de la copia conservada y de sus artefactos.
- `AGENTS-before.md` y `PINNED-PERSISTENCE-before.json`: política y marcador anteriores a la nueva elección del usuario.
