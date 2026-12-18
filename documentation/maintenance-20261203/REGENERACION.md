# Regeneración de ISO y recuperación ante regresiones

**Retención vigente confirmada el 5 de diciembre de 2026:** conservar la ISO v43 y el checkpoint funcional Am386 v62, SHA-256 `71bd4ea06c53a3ea1a15dc2a3d25f5565853a21fe7e484c7ee5938adee266ba3`. La elección posterior sustituye la retención RAW de v58 y v59. Sus estados siguen recuperables mediante CAS verificado. Consultar [la guía de limpieza y recuperación v62](../maintenance-20261205-v62-cleanup/REGENERACION-Y-LIMPIEZA.md) para las rutas actuales y los comandos de restauración de discos. Las notas siguientes conservan el historial.

**Actualización de retención, 4 de diciembre de 2026:** la ISO sigue siendo v43, pero el único disco elegido ahora es `reports/performance-v58/protected-am386-explorer/disk.img`, SHA-256 `832ec9db058ea049ccbea594c7442a6104cdfeceb21ff6b6bfec23d05f581d88`. Sustituye al disco v47 citado históricamente al final de esta guía. Consulta [la continuación de limpieza](../maintenance-20261204/REGENERACION-Y-LIMPIEZA.md). No ejecutes preparadores antiguos sobre el checkpoint conservado.

## Recuperación exacta, comprobada

Se conservaron datos de recuperación de **todas las ISO presentes antes de esta limpieza**: v26, v31, v32, v33, v34, v35, v38, v39, v40, v41, v42 y v43. Cada una fue reconstruida y comparada por tamaño y SHA-256 antes de permitir su borrado. No hacen falta las ISO antiguas, un invitado, QEMU, bibliotecas externas o red.

Se guardó una base v43 comprimida independiente de la ISO activa y, para las demás revisiones, diferencias de sectores con operaciones de copia y datos literales. Así se puede recuperar también la v43 si la copia activa se pierde o se modifica. El formato no ejecuta código de parches.

Conservar **juntos**:

- [iso_recovery.py](iso_recovery.py).
- El directorio [recovery](recovery), incluido `manifest.json`, `base-v43.bin.gz` y todos los `v*.delta.gz`.
- Preferiblemente todo `maintenance-20261203`, por sus hashes, fuentes y explicación.

No borrar el paquete como si fuese una caché: es lo que permite eliminar las ISO antiguas sin perder la capacidad de volver a ellas.

## Comandos

Listar las revisiones y hashes:

```powershell
python 'C:\Users\user\Downloads\win2000-386-plan\documentation\maintenance-20261203\iso_recovery.py' list
```

Comprobar una revisión sin dejar otra ISO en disco:

```powershell
python 'C:\Users\user\Downloads\win2000-386-plan\documentation\maintenance-20261203\iso_recovery.py' verify --revision 26
```

Regenerar v42 en una ubicación nueva:

```powershell
python 'C:\Users\user\Downloads\win2000-386-plan\documentation\maintenance-20261203\iso_recovery.py' restore --revision 42 --output 'C:\Users\user\Downloads\Windows2000-regeneradas\Windows 2000 v42 recuperada.iso'
Get-FileHash -Algorithm SHA256 -LiteralPath 'C:\Users\user\Downloads\Windows2000-regeneradas\Windows 2000 v42 recuperada.iso'
```

Recuperar la última referencia v43 aunque la ISO activa haya desaparecido:

```powershell
python 'C:\Users\user\Downloads\win2000-386-plan\documentation\maintenance-20261203\iso_recovery.py' restore --revision 43 --output 'C:\Users\user\Downloads\Windows2000-regeneradas\Windows 2000 v43 recuperada.iso'
```

El programa **rechaza sobrescribir** un archivo existente y comprueba tamaño/hash de la reconstrucción. Para las diferencias también se verifica el archivo comprimido y la base. Por defecto usa la base archivada; opcionalmente `--base 'C:\Users\user\Downloads\Windows 2000 - 386 installer v43 experimental.iso'` utiliza una ISO v43 existente después de verificar su hash. Una base de otra revisión o alterada se rechaza.

Reservar espacio para la ISO de salida y, al recuperar diferencias sin `--base`, una base temporal de unos 614 MB. El temporal anónimo se cierra al terminar. Si la salida falla por falta de espacio o datos corruptos, no utilizar el archivo parcial; elegir otra ruta de salida una vez resuelto el problema.

## Procedimiento ante una regresión

1. Identificar el SHA-256 de la ISO usada y el módulo afectado. No confundir el componente experimental v54 con contenido de la ISO v43.
2. Consultar `iso-build-lineage.json`, el manifiesto `reports/iteration*-iso.json` y los catálogos de offsets para localizar la primera revisión implicada.
3. Recuperar la revisión anterior **en una ruta nueva**, verificar su hash y comparar bajo la misma configuración de 86Box. Un medio recuperado reproduce el contenido histórico, no certifica que ese contenido sea estable.
4. Mantener intactos la referencia, el paquete y el último disco conservado. Para pruebas que escriban, crear una copia nueva explícitamente; no reutilizar un disco en ejecución.
5. Guardar la diferencia funcional, la prueba que falla y cualquier consulta/contraejemplo. Corregir el constructor, repetir los controles afectados y mantener separada la nueva revisión.
6. No promover hasta completar las puertas de instalación, escritorio, aplicaciones, estabilidad y rendimiento que siguen pendientes.

Después de investigar, retirar las copias temporales que se hayan creado y volver al criterio de una ISO y un disco conservados.

## Reconstrucción desde fuentes de los parches

La recuperación anterior es la ruta **probada** para volver a los medios existentes. Los constructores históricos permiten estudiar o generar una revisión nueva, pero no son comandos idempotentes: suelen rechazar salidas/directorios `media` existentes y algunos dependen de rutas locales absolutas. No ejecutarlos sobre el proyecto conservado a ciegas ni borrar sus directorios para forzar la ejecución.

| Medio | Constructor de ensamblado | Padre/documentación |
|---|---|---|
| v26 | `build_v26_serial_iso.py` | v25 y antecedentes v1–v26. |
| v31 | `build_direct_iso_v31.py` | v26; payloads preparados en `installer-v31`. |
| v32 | `build_cmpxchg_iso_v32.py` | Padre exacto en `iteration32-iso.json`. |
| v33 | `build_user_atomics_iso_v33.py` | Padre y rutas originales en `iteration33-iso.json`. |
| v34 | `build_interlocked_iso_v34.py` | Kernel/drivers/usuario; ver `iteration34-iso.json`. |
| v35 | `build_user_iso_v35.py` | `iteration35-iso.json`. |
| v38/v39/v40 | `build_fltmgr_iso_v38.py`, `build_fltmgr_iso_v39.py`, `build_fltmgr_iso_v40.py` | Padres por hash en sus manifiestos; no integrar el syscall privado de laboratorio. |
| v41 | `build_graphics_iso_v41.py` | ISO v40 y `installer-v41/graphics.json`. |
| v42 | `build_equivalent_iso_v42.py` | ISO v41 y `installer-v42/encodings.json`. |
| v43 | `build_reused_iso_v43.py` | **ISO v41**, no v42; aplica los payloads de reservas reutilizadas de v43. |

El backend de medios recorre las copias principales y CAB, selecciona por hash, expande/recomprime cuando corresponde, verifica los miembros por roundtrip, conserva nombres canónicos y compara archivos no cambiados y arranque El Torito/árboles del medio. No basta con copiar una DLL a un solo directorio I386.

Para reconstruir una revisión nueva desde código, preparar un entorno de construcción aislado con fuentes, originales, payloads, informes de prueba y herramientas identificados en `source-index.json` y `environment.json`. Revisar las rutas que contengan `C:\Users\user\Downloads`, restaurar los padres necesarios con `iso_recovery.py` y hacer que la salida vaya a un nombre nuevo. Si cambia un byte del medio, registrar un hash y una revisión nuevos; no actualizar un manifiesto antiguo para que coincida artificialmente.

## v1–v25 y medios no construidos

Las ISO v1–v25 ya no estaban presentes al comenzar esta limpieza. Se conservan sus hashes, fuentes, catálogos e instrucciones en el historial v1–v26, pero **no se certifica recuperación binaria exacta** sin recuperar primero sus medios originales y demás entradas. El medio fuente SP4/USP5.1 se identifica por el hash indicado en el historial; no estaba en Downloads. No confundir la documentación histórica con un kit autónomo que incluya ese CD.

No se fabrican entradas de recuperación para ISO v36/v37/v47/v54/v55 que no estén construidas y verificadas en los manifiestos.

## Reanudar la candidata v47 sin saltarse los controles

`build_movzx_iso_v47.py` separa `prepare`, `stage` y `assemble`. Las dos primeras fases ya tienen artefactos. `assemble` requiere `admission.json`, `exceptions/tests.json`, `selector-tests.json` y **`windows-tests.json` PASS**. Esta última condición no está satisfecha.

La v47 combinaría MOVZX seleccionado para 386 con la desactivación de la sustitución XCHG rechazada por COW. No llamar a `assemble` ni inventar PASS hasta obtener evidencia real dentro de Windows. v54/v55 no tienen una ISO promovida ni se incorporan automáticamente a v47.

## Estado histórico del 3 de diciembre: disco v47 y cargador auxiliar

El disco conservado es `reports/movzx-v47/windows/486/disk.img`. La configuración histórica `86box.cfg` utilizaba además un pequeño `boot.img` en el primer canal para cargar WINNT.1 del segundo disco. Se eliminó ese archivo activo para cumplir el criterio de un solo disco, pero sus bytes se guardaron en `recovery/86box-loader-v47.support.gz`, con hash y prueba de roundtrip en `86box-loader-support.json`.

Para volver a usar **esa configuración de dos discos** en una investigación futura hay que recrear explícitamente el cargador auxiliar. Esto vuelve a crear un segundo archivo de disco temporal; no lo hace automáticamente la limpieza:

```powershell
@'
import gzip,hashlib,json
from pathlib import Path
root=Path(r'C:\Users\user\Downloads\win2000-386-plan\documentation\maintenance-20261203')
m=json.loads((root/'86box-loader-support.json').read_text(encoding='utf-8'))
blob=gzip.decompress((root/m['archive']).read_bytes())
assert hashlib.sha256(blob).hexdigest()==m['sha256']
with Path(m['original']).open('xb') as f:
    f.write(blob)
print('Cargador auxiliar verificado y recreado')
'@ | python -
```

El disco principal no se modificó durante la limpieza. Su procedencia, cambios de hive/sonda y fallos anteriores siguen documentados en sus `plan.json`, `worker.json` y resultados de 86Box. El antiguo acceso directo v26 y los preparadores que apuntan a discos eliminados son históricos: no son el punto de entrada recomendado.
