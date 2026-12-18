# Copia original del kernel conservada en SP4.CAB de la ISO v17

La revisión del constructor y del reporte iteration17-iso.json confirma que se sustituyeron I386/NTOSKRNL.EX_ e I386/NTKRNLMP.EX_. Son CAB individuales aunque su extensión termine en EX_. Ese constructor conserva los otros payloads y no reconstruye SP4.CAB.

Se leyó la ISO v17 con pycdlib sin montarla. Se extrajo I386/SP4.CAB a este directorio nuevo, se enumeró con expand.exe -D y se extrajeron únicamente ntoskrnl.exe y ntkrnlmp.exe. review.json contiene los hashes. Ambos miembros son originales. NTOSKRNL: 1691648 bytes, SHA256 84172dbd7e148dcf6e87c2e75e0c8716b3afcb6041b39802f63fd7fb67d7a152, exactamente igual al kernel restaurado observado en el disco de la VM. El kernel UP v17 esperado es ad2416f1614d351e068e35334fe64288326cf02cb4e794ee293fd194b8d09f14.

Hallazgo confirmado: quedó una fuente accesible del kernel original dentro del medio. No se capturó la operación de copia de SFC y esta coincidencia no demuestra por sí sola que SP4.CAB fuera la fuente concreta utilizada. El rechazo de firma y el cambio del archivo instalado sí se documentaron por separado.

La comparación previa con XP era incompleta: en XP se reemplazaron además los dos miembros de SP3.CAB; aquí los dos miembros de SP4.CAB quedaron sin reemplazar. Antes de diseñar cambios amplios de confianza, corregir esta omisión en una nueva iteración y revisar todas las fuentes de restauración y actualización; después validar la conducta real de SFC con los binarios modificados. La aceptación de firmas sigue pendiente, no queda demostrada por reconstruir un CAB.

Solo se crearon archivos de evidencia. No se modificó la ISO, la VM ni su disco y no se ejecutó un constructor.
