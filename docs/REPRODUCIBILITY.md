# Reproducir y continuar la investigación

El repositorio conserva los nombres y rutas del laboratorio para poder seguir la procedencia de cada experimento. Muchos ejecutores históricos usan rutas de Windows y dependencias de los proyectos vecinos NT4 y XP. Los resultados guardados son evidencia histórica. Un clon limpio necesita preparar sus entradas antes de ejecutar esos bancos.

## Comprobar la publicación

Con Python y su biblioteca estándar

    python tools/verify_publication.py

Los informes de más de 4 MiB se conservan comprimidos por contenido. Las consultas SMT y muchos JSON pequeños están en lotes ZIP verificables. evidence/publication-manifest.json relaciona la ruta histórica con el archivo comprimido y los SHA-256 original y publicado. Para recuperar un informe concreto

    python tools/verify_publication.py --materialize reports/helper-closure-v59/inventory.json

La herramienta rechaza sobrescribir contenido distinto. No reconstruye medios Windows. Algunos archivos se excluyeron de la publicación por contener bytes NUL o una codificación no identificada. El manifiesto documenta esos casos y cualquier redacción aplicada a credenciales reconocidas. Los archivos originales del laboratorio permanecen independientes.

## Demostraciones portables

Instalar en un entorno virtual las dependencias descritas en requirements-research.txt. Python 3.14.7 fue el intérprete usado en la preparación del repositorio. La publicación incluye pruebas SMT que pueden verificarse sin iniciar un invitado.

    python portable_arithmetic_proofs_v56.py --output evidence-local/portable-arithmetic.json

La comprobación de un SMT2 requiere usar el solver y la respuesta esperada de su contrato. SAT es la respuesta correcta en muchos controles negativos. UNKNOWN y los timeouts se conservan como resultados inconclusos.

## Bancos con Windows y 86Box

Las pruebas funcionales requieren medios y binarios de Windows obtenidos por el investigador, más el emulador y las ROM correspondientes. Sus identidades y configuraciones esperadas figuran en los informes. Los ejecutores no forman una instalación automática portátil. Revisar cada ruta, las entradas y los efectos antes de usar un preparador antiguo.

La sesión v67 usó 86Box 5.2, build 8000, ejecutable SHA-256 3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9. La referencia principal fue Am386 DX-40 con 32 MiB. Los perfiles 486 y Am5x86 tienen contratos y resultados propios. El perfil de 160 MHz es experimental.

Usar copias privadas, conservar las garantías de permisos, atomicidad, excepciones y sincronización, y separar resultados de un fragmento aislado de los del sistema completo. Mantener los controles A/A y B/B, la frecuencia y el número de operaciones del denominador PIT, los órdenes alternados y los resultados negativos. No se transforma un fallo de contrato en una aceptación por tener menor tamaño.

Los auxiliares de prueba reutilizados de NT4 y XP deben contrastarse con sus versiones de origen. Los informes cruzados identifican las fuentes. La reutilización de métodos no acredita reutilizar offsets ni costes entre versiones.

## Recuperación de medios privados

La limpieza documentada en documentation/maintenance-20261214-latest/RESTAURAR.md conserva los métodos y hashes para recuperar los medios en el archivo privado del propietario. Los objetos CAS de disco, RAM, ISO y deltas no están alojados en este repositorio. Los comandos de recuperación requieren ese archivo privado completo y una ruta nueva. Un clon de GitHub por sí solo no puede restaurar un disco.

La última ISO histórica es v43. El último RAW conservado, v67-working, corresponde a una campaña interrumpida. La referencia reparada 6bd3e45f tiene otra identidad. Consultar docs/STATUS.md antes de elegir un estado para investigar una regresión.

