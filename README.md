# Windows2000On386

**App portable:** descarga [Windows2000On386 ISO Builder para Windows x64](https://github.com/RubberWarrior1999/Windows2000On386/releases/tag/v1.0.0-experimental).
Abre el `.exe` directamente, sin instalar Python. Pulsa **Elegir ISO original y crear**:
el parche está incluido y la app prepara automáticamente la salida en
Descargas / Windows2000On386. No pide un paquete de parche ni carpetas de trabajo.
[Uso, fuentes y alcance](iso-builder/README.es.md).
La creación del medio está comprobada por separado del arranque y vídeo de la
VM privada; no se afirma todavía una instalación limpia completa desde la ISO.

Investigación de compatibilidad y rendimiento de Windows 2000 sobre Intel 80386 y AMD Am386. Reúne los constructores de parches, modelos semánticos, pruebas SMT, auditorías de instrucciones, bancos de medición y documentación desarrollados durante el proyecto.

La investigación consiguió arrancar Windows 2000 en el modelo Am386 DX-40 de 86Box 5.2, mostrar su animación de arranque original y llegar al escritorio. Las campañas posteriores repararon la FAT, restauraron Autochk y verificaron persistencia y apagado nativo en referencias concretas.

La referencia de funcionamiento del proyecto es el arranque normal, con animación original y vídeo normal. El 18 de diciembre se verificó Cirrus GD5434 ISA a 800×600 y 16 bits (65.536 colores) en la copia privada Am386 DX-40. Por petición del usuario se documenta también un modo ligero opcional de 640×480 y 16 colores mediante BASEVIDEO; no es un requisito del 386. NOGUIBOOT no forma parte de ninguno de los perfiles de uso. La selección de un medio de distribución debe corresponder a un checkpoint normal verificado, no al último disco experimental. Consultar [Arranque y vídeo](docs/BOOT-AND-VIDEO.md), [modos normal y ligero](docs/VIDEO-MODES.md) y [reparación Cirrus](docs/CIRRUS-ISA-REPAIR-20261218.md).

Las propuestas de optimización más recientes permanecen en laboratorio. Los informes conservan las hipótesis, contraejemplos, resultados negativos y diferencias entre una prueba aislada y la validación del sistema completo.

**English.** Compatibility and performance research for Windows 2000 on Intel 80386 and AMD Am386, including patch builders, semantic models, SMT proofs, instruction audits, benchmarks and historical results. Successful desktop boots were observed in the specified 86Box model. Recent optimization candidates remain experimental. Windows installation media and private recovery payloads are not distributed here.

| Para comenzar | Documento |
|---|---|
| Estado actual y referencias verificadas | [Estado](docs/STATUS.md) |
| Mapa de la documentación histórica | [Índice](docs/INDEX.md) |
| Entorno, comprobaciones y reproducción | [Reproducibilidad](docs/REPRODUCIBILITY.md) |
| Última sesión de ingeniería | [Informe de 30 minutos](SESSION-W2K-386-30MIN-FINAL.md) |
| Historial y linaje de las ISO | [Documentación consolidada](documentation/maintenance-20261203/README.md) |
| Recuperación de los medios privados | [Guía de restauración](documentation/maintenance-20261214-latest/RESTAURAR.md) |
| Procedencia y alcance de la publicación | [NOTICE](NOTICE.md) |

El código mantiene los nombres de las revisiones históricas para permitir comparar sus contratos y resultados. Los archivos de la raíz incluyen constructores, verificadores y ejecutores. Las carpetas installer-v* conservan metadatos de las variantes. reports contiene las campañas, catálogos y pruebas. documentation reúne el historial, el linaje y las recetas de recuperación. Los informes grandes están comprimidos en evidence/objects, identificados por SHA-256. Las consultas y los resultados pequeños se agrupan en evidence/bundles.

| Área | Punto de entrada |
|---|---|
| Constructor histórico de compatibilidad del kernel | [build_kernel_386.py](build_kernel_386.py) |
| Demostraciones aritméticas portables | [portable_arithmetic_proofs_v56.py](portable_arithmetic_proofs_v56.py) |
| Auditoría, contratos y mediciones recientes | [Sesión v67](reports/performance-v67/session-30m) |
| Estado histórico e interrupciones | [CURRENT-STATE.md](CURRENT-STATE.md) y [INTERRUPTIONS.md](INTERRUPTIONS.md) |
| Integridad y recuperación de evidencia textual | [Verificador](tools/verify_publication.py) |

Después de clonar, se puede comprobar la integridad del material de investigación sin iniciar Windows

    python tools/verify_publication.py

Para consultar un informe grande en su ruta histórica

    python tools/verify_publication.py --materialize reports/helper-closure-v59/inventory.json

La comprobación necesita únicamente la biblioteca estándar de Python. Las pruebas SMT y los demás bancos requieren las dependencias y entradas descritas en [Reproducibilidad](docs/REPRODUCIBILITY.md). Los ejecutores históricos contienen rutas y dependencias del laboratorio que deben prepararse antes de usarlos.

La ISO histórica más reciente es v43. Performance v67 identifica una campaña de investigación, con referencias de disco y candidatos propios. El RAW experimental más reciente corresponde a una ejecución interrumpida; la referencia reparada de almacenamiento tiene otra identidad y sus hashes están documentados. Ninguno se elige automáticamente como perfil de distribución por su fecha.

El repositorio contiene código, metadatos y evidencia textual. Los discos, ISO, binarios de Windows, RAM, ROM y bloques privados de recuperación permanecen en el archivo local del proyecto. Sus recetas y hashes se conservan para investigar regresiones. Las fuentes originales del laboratorio permanecen independientes de esta publicación.

La preparación del repositorio no asigna una licencia global nueva. Consultar [NOTICE](NOTICE.md) y las atribuciones de cada componente.

