# Windows 2000 para 386/486: documentación y recuperación

Fecha de cierre y limpieza: **3 de diciembre de 2026**, zona America/Caracas.

Este índice reúne el historial v1–v55, las instrucciones de trabajo, las coordenadas de los parches y candidatos, las demostraciones, las mediciones y la recuperación de los medios. El proyecto está en `C:\Users\user\Downloads\win2000-386-plan`.

Los tres adjuntos originales de instrucciones se copiaron sin modificar en [instrucciones-originales](instrucciones-originales/index.json), con sus hashes y procedencia.

## Estado conservado

- **Última ISO:** `C:\Users\user\Downloads\Windows 2000 - 386 installer v43 experimental.iso`. SHA-256: `b7b54cff46ba4a757c3f65923e67b9084da9a66931fd0697750c20883269493e`.
- **Último disco de prueba de 86Box:** `reports/movzx-v47/windows/486/disk.img`. Su identidad exacta está en [cleanup-plan.json](cleanup-plan.json) y el resultado de conservación en [cleanup-result.json](cleanup-result.json).
- La ISO v47 **no llegó a ensamblarse**. MSVCRT v54 y la superoptimización v55 son de laboratorio; no están incluidos en la ISO v43.
- El disco conservado no es una instalación validada como estable. Las pruebas WINNT.1 no alcanzaron la sonda; la copia WINNT.0 creada posteriormente para QEMU falló al cargar SYSTEM y se eliminó por petición del usuario.
- Se retiraron los medios antiguos y el trabajo operativo de QEMU de este proyecto. Los demás proyectos y el programa compartido instalado fuera de este proyecto quedan fuera de esta limpieza.

La nueva instrucción del usuario de conservar solo los medios más recientes sustituye la instrucción anterior de conservar todas las ISO. Los informes antiguos mantienen su fecha y significado histórico.

## Documentación principal

1. [Historial v27–v55 y estado de cada línea](HISTORIAL.md).
2. [Instrucciones y criterios de aceptación](INSTRUCCIONES.md).
3. [Offsets, instrucciones y uso correcto de los catálogos](OFFSETS.md).
4. [Cómo regenerar las ISO y volver a una revisión anterior](REGENERACION.md).
5. [Limpieza: alcance, exclusiones y comprobaciones](LIMPIEZA.md).
6. [Historial completo anterior v1–v26](../history-v1-v26/Windows-2000-386-History-ES.md), con su [buscador sin conexión](../history-v1-v26/index.html).

## Índices y evidencia

| Archivo | Contenido |
|---|---|
| [evidence-index.csv](evidence-index.csv) | Ruta, tamaño, SHA-256 y número de registros de coordenadas de cada fuente indexada. |
| [offsets-evidence.jsonl.gz](offsets-evidence.jsonl.gz) | Coordenadas declaradas, contexto y JSON Pointer que permiten volver al registro original. Incluye candidatos rechazados; no es una lista de parches aplicados. |
| [offset-sources.csv](offset-sources.csv) | Localización de los conjuntos de offsets, ordenados por número de registros. |
| [key-offsets.csv](key-offsets.csv) | Propuestas booleanas y mapa del componente MOVZX/MSVCRT, con offsets de archivo comprobados contra hashes y bytes. |
| [iso-build-lineage.json](iso-build-lineage.json) | Manifiestos de construcción y parentesco de los medios. |
| [source-snapshot.zip](source-snapshot.zip), [source-index.json](source-index.json) | Copia de fuentes del proyecto y dependencias locales importadas, con hashes. Excluye los ejecutores de QEMU retirados y las bibliotecas de terceros. |
| [environment.json](environment.json) | Intérprete, versiones y rutas de herramientas/dependencias observadas. |
| [recovery/manifest.json](recovery/manifest.json) | Las 12 ISO recuperables exactamente, hashes originales, archivos de recuperación y verificación de ida y vuelta. |
| [retired-validation-summary.json](retired-validation-summary.json) | Resultado histórico y hash de los informes retirados de QEMU. No contiene un ejecutor ni conserva sus volcados. |
| [documentation-check.json](documentation-check.json), [maintenance-check.json](maintenance-check.json) | Recuento y comprobación final de la documentación, recuperación y limpieza. |

Los informes, payloads, consultas SMT, fuentes ensamblador y binarios originales que no se han indicado para borrar permanecen en el proyecto. No se sustituyen por una descripción resumida. Los archivos comerciales del paquete de recuperación son para uso local con los medios del usuario; este directorio no se ha publicado.

## Qué significa una validación

Se distinguen descubrimiento lineal, código alcanzable demostrado, equivalencia formal, prueba de componente, prueba de excepciones, medición de 86Box, observación dentro de Windows y hardware físico. Ninguno de esos estados se convierte automáticamente en otro. En particular, los resultados de laboratorio no acreditan instalación, escritorio, estabilidad prolongada o una mejora global del sistema.
