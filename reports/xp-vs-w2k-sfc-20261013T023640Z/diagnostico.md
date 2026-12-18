# Diferencia entre la conservación del kernel XP y la restauración en Windows 2000

Revisión de discos FAT16 en rb, sin montar ni editar. Se preservaron los binarios, hives y registros seleccionados; Windows 2000 seguía abierto y sus lecturas no son atómicas. No se abrió la VM XP ni se envió entrada a ninguna VM.

## Corrección de la afirmación anterior

La afirmación «en XP no quedó registrada una restauración del kernel» era incorrecta. Los snapshots de Setup consultados antes no abarcaban el final de instalación. El SETUPACT.LOG completo del disco XP conservado contiene para ntoskrnl.exe pares de mensajes de firma rechazada: primero «has been restored», seguido por «could not be restored». SETUPERR.LOG también contiene el fracaso de restauración. protection-log-contexts.json preserva los contextos y xp-SETUPACT.LOG.txt / xp-SETUPERR.LOG.txt son copias redactadas. No interpretar el primer mensaje aislado como prueba de que quedó el kernel Microsoft.

El kernel instalado XP es de 2199552 bytes y SHA256 f9021cd9c28e3a17b67c7e449b7883abc76c91d935019950e1c66dc4b9aa9101, exactamente el kernel modificado de v3.1, según el manifiesto iso_v3_1_build.json y los binarios conservados. El de Windows 2000 es el original de 1691648 bytes y SHA256 84172dbd7e148dcf6e87c2e75e0c8716b3afcb6041b39802f63fd7fb67d7a152, diferente del v17 esperado.

## Diferencia de fuentes demostrada por extracción

XP conserva /WINDOWS/DRIVER~1/I386/SP3.CAB, equivalente por hash al SP3.CAB reconstruido en candidate-v3/packaged. Hash del CAB: af60f0c634791dd7151bdbf5b7f42b63751a0dacbb9171214e2d67c912f08db6. Se extrajeron sus miembros ntoskrnl.exe y ntkrnlmp.exe con expand.exe: ambos tienen el hash f9021cd9c28e3a17b67c7e449b7883abc76c91d935019950e1c66dc4b9aa9101. Los kernels de los CAB individuales I386 también fueron reemplazados por el constructor XP.

Windows 2000 conserva /WINNT.1/DRIVER~1/I386/SP4.CAB, hash 79bf8f1666e13942abd82a62d6b6522225e99582d87af3c7f0d4f5908875112d, igual al de su ISO v17. ntoskrnl.exe extraído tiene SHA256 84172dbd7e148dcf6e87c2e75e0c8716b3afcb6041b39802f63fd7fb67d7a152 y ntkrnlmp.exe 0475b4d13494a377af1cbcc6b3a9f20074460424a97c260766b1c8e1effc2c81: originales. El UP coincide exactamente con el restaurado. El constructor v17 reemplaza los CAB individuales I386/NTOSKRNL.EX_ y NTKRNLMP.EX_, pero deja ese SP4.CAB sin reconstruir.

cached-cab-comparison.json, disk-kernel-sources.json y los CAB/miembros extraídos en xp/ y w2k/ permiten repetir la comparación. Enumeración: expand.exe -D CAB; extracción de cada miembro: expand.exe -F:ntoskrnl.exe CAB DIRECTORIO_NUEVO, y análogo para ntkrnlmp.exe. No ejecutar estos comandos con destino al medio o disco originales.

## Configuración comparada

Se analizaron offline las hives SOFTWARE y SYSTEM preservadas, sin reg load ni escribir al registro. En ambos: Winlogon/SFCDisable=0 y SfcQuota=0xffffffff; Setup/DriverCachePath=%SystemRoot%\\Driver Cache, SourcePath=E:\\ y ServicePackSourcePath=E:\\. Por tanto no se encontró una diferencia en esos ajustes que explique el resultado. SystemSetupInProgress es 0 en XP terminado y 1 en Windows 2000 todavía instalando. registry-selected-values.json contiene solo los valores seleccionados, sin claves de producto.

## Conclusión y límite causal

La diferencia concreta demostrada es la coherencia de las fuentes de kernel: XP tenía el modificado también en el CAB local de recuperación; Windows 2000 conserva una fuente local del original. XP además rechazó las firmas y registró intentos fallidos de restauración; no hay evidencia de que nuestros parches tuvieran una firma aceptada ni de una solución completa de confianza. Esta combinación respalda fuertemente la explicación de por qué el resultado final difiere.

No se capturó la operación histórica de copia ni la elección de fuente interna de SFC. No se puede afirmar como trazado directamente que cada intento XP recopiara SP3.CAB o que Windows 2000 copiara precisamente SP4.CAB. Tampoco se ha probado que actualizar SP4.CAB por sí solo elimine los errores de firma o todos los problemas de protección. Eso requiere una prueba controlada en una nueva copia/instalación, antes y después de SFC, con hashes y logs.

Prioridad: corregir todas las fuentes de restauración/actualización en la próxima iteración y validar SFC, antes de introducir cambios más amplios en confianza. Conservar por separado los pendientes de TxfAux/update. No se aplicaron modificaciones ni reinicios.
