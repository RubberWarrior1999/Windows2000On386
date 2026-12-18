# Alcance y comprobaciones de limpieza

**Registro histórico del 3 de diciembre.** La selección del disco v47 quedó sustituida el 4 de diciembre por el checkpoint funcional Am386 v58. La [continuación de limpieza](../maintenance-20261204/REGENERACION-Y-LIMPIEZA.md) y su `verificacion.json` identifican los medios conservados actualmente. Los resultados antiguos se mantienen como evidencia histórica.

## Autorización y selección

El usuario pidió documentar el proyecto, borrar los medios antiguos, dejar solo la ISO y el disco de prueba más recientes y eliminar lo realizado con QEMU. Esto sustituye la política anterior de retener todas las ISO.

El alcance es Windows 2000 / 386 en `win2000-386-plan` y sus ISO de nombre `Windows 2000 - 386 installer v*.iso` directamente en Downloads. No se eliminan medios de NT4, XP, Server, Windows 7/8/10/11 u otros proyectos. Tampoco se desinstala un programa compartido de `Program Files`.

Se conserva la ISO v43. El disco de fecha más reciente pertenecía a la copia WINNT.0 preparada para QEMU y se elimina conforme a la última instrucción; se conserva el más reciente de los discos de 86Box, `reports/movzx-v47/windows/486/disk.img`.

## Qué se elimina

- Las 11 ISO anteriores presentes: v26, v31–v35 y v38–v42. Las 12 ISO, incluida la v43 conservada, tienen recuperación exacta comprobada.
- Los discos antiguos del proyecto, incluidos clones de instalación, soportes de arranque y disquetes de benchmarks `.img`, salvo el disco conservado.
- Los ejecutores/preparadores específicos de QEMU, su bytecode, ROM copiadas para QEMU, volcados de RAM, capturas, monitores y resultados operativos en sus directorios de prueba.
- La copia de Windows `superopt-v55/windows-v0` creada para QEMU.

No se confunden extensiones con formato: `e100s960.ima` es un payload de firmware y los `.dsk` de los medios Win9x de esta investigación son recursos, no discos de VM. Se conservan. Las ROM de 86Box y los payloads originales/parchados, catálogos, fuentes, pruebas, SMT y configuraciones históricas no destinados a QEMU permanecen.

Los resultados de QEMU se anotaron como hechos históricos antes de retirar sus archivos. No se conservan como dependencia de ejecución ni se presentan como una prueba reproducida durante esta limpieza.

## Registro exacto

[cleanup-plan.json](cleanup-plan.json) fija cada archivo a borrar por ruta absoluta, tamaño, SHA-256 y motivo, y registra los dos medios conservados. [cleanup-result.json](cleanup-result.json) registra el resultado por archivo y el espacio lógico eliminado. El paquete de recuperación ocupa espacio propio; el ahorro neto lógico se informa descontando la nueva documentación y recuperación.

Antes de borrar se comprueba el paquete, las reconstrucciones, los límites de Downloads/proyecto, la identidad de los archivos y que las imágenes no estén abiertas por otro proceso. Se utilizan rutas literales, sin borrados recursivos ni comodines en la ejecución destructiva. La ISO y el disco conservados se vuelven a verificar al terminar.

Los hashes anteriores referidos a discos borrados sirven como procedencia histórica. **No se guardaron copias completas de todos los discos antiguos:** se eliminan sus estados de instalación, no solo sus nombres. La recuperación exacta certificada en este paquete corresponde a las ISO y al pequeño cargador auxiliar, no a esos discos antiguos.

## Limitaciones que permanecen

El disco conservado no acredita arranque/escritorio estable; la sonda v47 no terminó. Se eliminó el cargador auxiliar activo y se documentó cómo recrearlo explícitamente. No se inicia automáticamente ninguna VM al abrir la documentación. La limpieza no ensambla ni promueve una revisión de rendimiento.
