# Criterios de publicación de la edición 386

Objetivo: que la misma ISO, instalada desde cero con una configuración documentada, complete Setup y arranque sin reparar archivos manualmente ni descartar diálogos de error. No se equipara una matriz de pruebas offline aprobada con una instalación completa. Dos ejecuciones correctas aportan evidencia de repetibilidad; no garantizan ausencia de cualquier fallo futuro. La reproducibilidad funcional de Setup y la identidad bit a bit entre dos compilaciones son verificaciones distintas.

## Resultado actual

verify_known_installation_failures.py 17 devolvió BLOCKED. Ambos manifiestos carecen de 159 sitios validados de TxfAux.dll y del sitio confirmado update.exe RVA 0x7fa41 (160 sitios por kernel). Esta cuenta no incluye variantes de update.exe aún sin identificar. Falta además validar una solución para firmas/restauración. v17.json conserva la comparación. Se comprobaron seis casos del control de identidad: acepta el sitio exacto y rechaza ausencia, SHA de módulo incorrecto, RVA incorrecto, bytes diferentes y ausencia de identidad.

El control es de publicación y se ejecuta explícitamente; todavía no está conectado a un proceso de publicación. No impide construir una ISO experimental para realizar las pruebas que faltan. No implementa el shim ni la aceptación de firmas, no altera la VM y no demuestra que las guardias de un sitio funcionen solo porque aparezca en un manifiesto. La matriz de ejecución debe demostrarlo por separado.

## Condiciones antes de distribuir una nueva ISO como validada

1. Integrar TxfAux y las variantes exactas de update.exe después de validar bytes, identidad, tamaño/checksum, relocaciones y rutas. Mantener documentadas las variantes no resueltas. Ejecutar pruebas de guardias, resultados exitosos/fallidos de CMPXCHG, flags, atomicidad UP y fallos de memoria, con los binarios finales.
2. Resolver la aceptación limitada de los archivos modificados. Una firma propia no equivale a firma Microsoft/WHQL. Probar aceptación de archivos autorizados y rechazo de alteraciones, firmante ajeno, archivos no listados y catálogos alterados mediante el verificador exacto del invitado. No sustituir WinVerifyTrust globalmente por éxito.
3. Inventariar las fuentes que realmente pueden restaurar archivos: I386, CAB, paquetes/Service Pack, caché y fuentes adicionales encontradas en Setup. Verificar los bytes extraídos, no solamente el nombre de archivo. Conservar políticas coherentes para NTOSKRNL y LSASRV y las demás modificaciones. No desactivar el heap clásico en CPUs sin CX8.
4. Ejecutar al menos dos instalaciones independientes desde discos vacíos, usando la misma ISO final y la configuración objetivo documentada. Conservar hash de ISO, hardware/configuración, logs completos redactados, errores y eventos de instalación. Las instalaciones deben llegar al escritorio y superar un nuevo arranque. No aceptar como éxito una instalación que necesitó ignorar errores o reponer manualmente el kernel.
5. Verificar el kernel instalado tras Setup y el kernel residente tras reinicio y tras SFC. Verificar también todos los demás archivos modificados y sus fuentes de restauración. Revisar que COM+/MSDTC y los paquetes de actualización que forman parte de esta ISO se instalen; distinguir exclusiones intencionales de componentes fallidos.
6. Registrar fuentes, herramientas, parámetros, semillas y hashes de todos los resultados. Comparar dos compilaciones por separado para determinar si la ISO es idéntica bit a bit; si hay metadatos variables, explicarlos y no afirmar identidad binaria.

## Contrato del control de publicación

Ejecutar `python verify_known_installation_failures.py N --output RUTA_NUEVA.json`.
Código de salida 1 significa BLOCKED y 0 PASS. El archivo de salida se crea con exclusión para no sobrescribir evidencia. El script lee binarios y reportes locales, nunca el disco de la VM.

Para una iteración futura, el reporte revisado `reports/iterationN-installation-release-validation.json` debe indicar `iteration`, `reviewed: true`, `kernel_sha256` con las dos imágenes finales, `iso_path` y `iso_sha256`. `checks` contiene `own_trust_positive_and_negative_cases`, `all_restore_sources_accounted`, `txfaux_and_update_runtime_regressions` y `full_exact_binary_regression`. Cada entrada requiere `passed`, `evidence` (ruta) y `evidence_sha256`.

`clean_installations` contiene al menos dos ejecuciones con `run_id` distintos, `passed`, `iso_sha256`, `evidence` y `evidence_sha256`. Cada una documenta `after_setup`, `after_reboot` y `after_sfc`, con `installed_kernel_sha256`; los dos últimos requieren también `resident_kernel_sha256` del kernel UP objetivo. Sus evidencias deben cubrir todos los criterios anteriores, incluyendo los otros archivos protegidos. El control verifica enlaces y hashes de los reportes; la revisión del contenido y la ejecución real de las pruebas son indispensables. Un JSON marcado como aprobado por sí solo no demuestra el comportamiento del invitado.

Pendiente: implementar las correcciones, ejecutar esas pruebas e integrar este control en la publicación. No se generó una ISO corregida ni se reparó la instalación actual en este trabajo.
