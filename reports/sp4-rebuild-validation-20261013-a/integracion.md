# Corrección de SP4.CAB incluida en el constructor de la próxima ISO

build_iteration3_iso.py, para iteraciones >=18, toma como base la ISO v17 por su SHA256 exacto y reconstruye I386/SP4.CAB mediante rebuild_sp4_cab.py. Usa los ntoskrnl.exe y ntkrnlmp.exe finales de installer-vN, no los de una iteración fija. Actualiza las entradas ISO/Joliet de SP4.CAB junto con los CAB individuales de los kernels y verifica la extracción exacta de los tres payloads. Conserva los controles previos de regresión de la compilación. No se ha construido todavía una ISO nueva ni se han pasado las pruebas pendientes de esa futura versión.

La prueba de empaquetado de este directorio utilizó los kernels existentes v17 como entradas para no adelantar ni sustituir los cambios pendientes. Resultado: 158 miembros extraídos y verificados; dos kernels modificados y los otros 156 archivos idénticos a los del SP4.CAB de origen. report.json conserva hashes de los dos kernels y del CAB reconstruido. original/, rebuilt/ y verified/ preservan el material de comparación.

test_sp4_recovery_cab.py comprobó que el CAB reconstruido coincide con los kernels finales y los archivos originales restantes; rechazó el inventario con kernels originales y la identidad alterada de otro archivo. regression-check.json contiene PASS. Los tres scripts pasaron comprobación de sintaxis Python.

La ISO v17, la instalación en marcha y el disco de la VM no se modificaron. La incorporación a la ISO y, por tanto, la copia que Setup haga a Driver Cache sucederá cuando se construya e instale la próxima versión. El contenido de la caché instalada debe verificarse también durante las pruebas de instalación.

Esto corrige la fuente original conservada en SP4.CAB. No demuestra aceptación de firmas, ausencia de otras fuentes originales en paquetes de actualización, ni compatibilidad completa de la próxima edición. Esas validaciones y las correcciones de TxfAux/update siguen pendientes.

Reproducción sin modificar medios existentes:

`python rebuild_sp4_cab.py "RUTA_ISO_V17" "RUTA_INSTALLER_CON_KERNELS_FINALES" "DIRECTORIO_NUEVO"`

`python test_sp4_recovery_cab.py "DIRECTORIO_NUEVO"`

El directorio de trabajo debe ser nuevo. El origen SP4.CAB se comprueba por hash antes de extraerlo; se valida el inventario y todos los bytes tras recomprimir/descomprimir. No se escribe en ninguna imagen de disco.
