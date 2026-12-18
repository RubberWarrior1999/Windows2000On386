"""Evidence-first report; experiment remains separate from strict references and ISO."""
import hashlib,json
from pathlib import Path
from proof_cache_v57x import R,O

def read(path):return json.loads(Path(path).read_text())
def main():
    w=O/'windows-recovery';eng=w/'engquery';checkpoint=read(w/'native-functional-baseline/checkpoint.json');vga=read(eng/'manifest.json')
    ab=read(w/'arithmetic-AB/comparison-fixed.json');rom=read(eng/'CPU-model-tests.json');foreign=read(O/'foreign-GDI-import-audit.json');api=read(O/'foreign-EngQuery-tests.json')
    pareto=read(O/'contract-Pareto.json');ssa=read(O/'SSA-edge-transfer.json');runtime=read(eng/'runtime-query.json');graphics=read(eng/'windows-native/result.json');template=read(w/'VGA-contract-audit.json')
    assert ab['status']=='PASS_WINDOWS_COMPONENT_AB' and rom['status']=='PASS_FIVE_CPU_MODELS' and graphics['status']=='GRAPHICS_PROBE_PASS'
    cases=[]
    for label in ['win32k-only','videoprt-only','vga-only','vga-original-entry','vga-selector-no-ntos']:
        result=read(w/'graphics-bisection'/label/'result.json');cases.append(dict(case=label,verdict=result['verdict'],path=str(w/'graphics-bisection'/label/'result.json')))
    catalog=dict(status='EXPERIMENTAL_COMPONENT_VALIDATED_NOT_PROMOTED',checkpoint=checkpoint['disk_sha256'],graphics_bisection=cases,
      root_cause='VGA imports WIN32K.SYS and ntoskrnl.exe simultaneously; exact loader rejects the combination with STATUS_PROCEDURE_NOT_FOUND before its entry.',
      exact_kernel_failure_branch_RVA=0xcec53,exact_kernel_failure_status_RVA=0xcf0f8,NTSTATUS='0xC000007A',STOP='0xB4',
      VGA_candidate=dict(path=str(eng/'vga.dll'),sha256=vga['sha256'],added_bytes=vga['added_bytes'],selector='query success AND processors==1 AND CPUlevel==3',
        direct_NTOS_import_removed=True,loader_restriction_unchanged=True,existing_permissions_unchanged=True,original_DDI_entry_preserved=True,
        exact_code_cases=42,CPU_ROM_cases=35,Windows_graphics_pixel_checks=4096,runtime_query=runtime['matches']),
      arithmetic_AB=ab,SSA_projects=ssa['projects_validated'],SSA_regressions_per_project=10,measured_arithmetic_alternatives=11,contract_Pareto_frontiers=15,
      foreign_audit=dict(PE_images=foreign['PE_images_considered'],GDI_importers=len(foreign['GDI_importers']),mixed_imports=foreign['mixed_import_images'],
        available_EngQuery_images=api['exported_images_tested'],API_cases=api['cases'],API_absent_images=len(api['absent_images']),unavailable_historical_unique_images=1,
        unavailable_SHA256='4d7294aee69ebd3a595ddaf200ee63a8d95f6b6807815f9829e6c284b34ce664',foreign_binaries_modified=False),
      remaining=['Windows386/486 installation and prolonged stability','Real SMP Windows initialization','Complete template/copy-consumer closure for graphics detours','Layout/entry certificates for compact arithmetic candidates','Remaining corpus work from its persistent checkpoint'],
      strict_reference_changed=False,ISO_changes=0,production_promoted=False)
    (O/'catalog-recovery.json').write_text(json.dumps(catalog,indent=2))
    table=[]
    for cpu in ['am386-dx40','intel-dx2-66','intel-dx4-100','amd-am5x86-133','amd-am5x86-160']:
        same=next(f for f in pareto['frontiers'] if f['contract']['cpu']==cpu and f['contract']['placement']=='same-window-functional')['front'][0]
        compact=next(f for f in pareto['frontiers'] if f['contract']['cpu']==cpu and f['contract']['placement']=='whole-function-relayout-functional')['front'][0]
        table.append(f"| {cpu} | {same['bytes']} | {same['saved']:.3f} | {compact['bytes']} | {compact['saved']:.3f} |")
    report=f'''# Windows 2000 v57: recuperación, VGA y comprobaciones aritméticas

Estado: experimento independiente, sin promoción. La ISO activa y las referencias
estrictas permanecen intactas. No se ha utilizado QEMU ni ninguna ventana visible.

## Punto de control con Explorer

Se conserva `windows-recovery/native-functional-baseline/disk.img`, protegido
contra escritura, con SHA-256 `{checkpoint['disk_sha256']}`. El manifiesto incluye
configuración, NVR, componentes, ejecutable de 86Box y evidencia del arranque.
La base utiliza WinChip2A233/m5ata, 128 MiB y gráficos originales. Alcanzar Explorer
no certifica por sí solo estabilidad ni funcionamiento de Windows en 386/486.

[Manifiesto del punto de control](windows-recovery/native-functional-baseline/checkpoint.json).
[Procedimiento de recuperación](windows-recovery/native-functional-baseline/RECUPERACION.md).
Cada prueba parte de otra copia; el punto de control nunca se conecta al emulador.

## Causa del STOP 0xB4

| Cambio único sobre el control | Resultado |
| --- | --- |
| WIN32K modificado | Explorer |
| VIDEOPRT modificado | Explorer |
| VGA modificado | STOP 0xB4 |
| VGA modificado con entrada original restaurada | STOP 0xB4 |
| VGA modificado retirando solo el descriptor NTOSKRNL | Explorer |

La última variante es una ablación diagnóstica nativa: no implementa una guardia
UP válida para 386 y no es un controlador aprobado. Aísla la causa en la nueva
dependencia `ntoskrnl.exe!KeNumberProcessors`, mezclada con WIN32K.

El núcleo exacto contiene la comprobación en RVA `0xCEC53`; su ruta de rechazo
carga `0xC000007A` (`STATUS_PROCEDURE_NOT_FOUND`) en RVA `0xCF0F8`. Se verificaron
cinco combinaciones de importación ejecutando el código real y `_strnicmp`, con
evidencia de entrada desde inicialización/tabla de servicios. La comprobación del
fragmento no se presenta como una captura del NTSTATUS durante el arranque.

[Prueba del cargador exacto](windows-recovery/GDI-import-policy-proof.json).
[Catálogo de bisección](catalog-recovery.json).

## Solución experimental con EngQuerySystemAttribute

Microsoft documenta la consulta desde Windows 2000 y su retorno BOOL.
[Documentación de la API](https://learn.microsoft.com/en-us/windows/win32/api/winddi/nf-winddi-engquerysystemattribute).
En nuestro WIN32K original está exportada con ordinal 106 y RVA `0xB24EB`.
El código confirma `EngNumberOfProcessors=2`, ABI stdcall con dos argumentos y
`RET 8`. Consulta `ZwQuerySystemInformation(SystemBasicInformation)` y copia el
número de procesadores; la propia WIN32K conserva su dependencia legítima de NTOSKRNL.

La nueva VGA importa exclusivamente WIN32K mediante dos descriptores, conservando
los 26 slots IAT originales y reutilizando el slot añadido `0x15AB8` para la consulta.
No mueve operandos de importación existentes. El cargador real aceptó ambos
descriptores. No se modificó ni relajó ninguna regla del cargador.

- Entrada del selector: `0x15B10`; entrada DDI original: `0x4692`.
- Desvío de inicialización: `0x15B1F` → `0x{vga['stub_RVA']:X}`.
- Estado de la consulta: `0x{vga['state_RVA']:X}`; cuerpo de activación anterior: `0x15B44`.
- Activación únicamente con éxito BOOL, exactamente un procesador y nivel CPU 3.
- Ante fallo, cero, varios procesadores o CPU superior: ruta original, sin activar detours.
- Consulta una vez al inicializar, también en perfiles superiores para observar su disponibilidad.
- Crecimiento: {vga['added_bytes']} bytes; sin mover funciones existentes ni alterar reubicaciones o permisos de secciones.

SHA-256 de la VGA experimental:
`{vga['sha256']}`.
[Binario experimental](windows-recovery/engquery/vga.dll).
[Bytes, instrucciones, offsets, importaciones y contrato](windows-recovery/engquery/manifest.json).

La ruta conservadora conserva la infraestructura previa de excepciones y no
constituye una afirmación de que BSWAP nativo pueda ejecutarse en un 386 sin ella.
No se instala esta importación en versiones donde la exportación esté ausente.

## Validación de VGA

Pasaron 42 casos ejecutando VGA y WIN32K exactas: niveles 3/4/5, recuentos 0/1/2/32/255,
errores de consulta, NTSTATUS no negativo y dos bases de carga. Solo se simula la
respuesta de `ZwQuerySystemInformation`; se comprueban ABI, pila, resultado DDI,
guardia y activación de los trece sitios.

Pasaron además 35 casos en ROM privadas con los modelos Am386 DX-40, Intel DX2,
Intel DX4 y Am5x86 133/160. Las ROM ejecutan los bytes de la consulta y del selector,
usan la firma de reset real del modelo y verifican A20. Simulan la llamada al sistema
y reemplazan los destinos finales por indicadores; no ejecutan un Windows SMP.

En Windows real del control WinChip, la nueva VGA alcanzó Explorer sin bugcheck y
pasó 4.096 comprobaciones de píxeles en pantalla de 4 bits. La RAM captura:
VGA en `0xBFD02000`, llamada resuelta a `0xA00B24EB`, estado `[1,1,5,0]`:
consulta exitosa, un procesador, CPU5, ninguna activación 386. Se verificó una página
de estado escribible y exclusiva de supervisor. Esto no acredita W^X ni una prueba
de seguridad general del controlador.

[Casos de código exacto](windows-recovery/engquery/tests.json).
[Cinco modelos de CPU](windows-recovery/engquery/CPU-model-tests.json).
[Estado real de inicialización](windows-recovery/engquery/runtime-query.json).
[Prueba gráfica de Windows](windows-recovery/engquery/windows-native/result.json).

## Regiones de código y enseñanzas de DIBENG

La ABI de entrada nativa pasó en tres bases de carga. Se conservan todos los sitios
de reubicación originales. El recorrido inicial desde las veinte entradas DDI
identificaba dos BSWAP; se cerró después la evidencia de código de los trece mediante
los selectores locales en `0x8433/0x843F`, almacenados en `EBP-5Ch` y consumidos por
el salto `0x84EE` a `0x8538/0x84F4`. Esos dos punteros son selección de código, no
una copia de plantilla observada.

Permanece el veto a certificar globalmente consumidores de código como datos.
Equivalencia al ejecutar no garantiza equivalencia al copiar bytes y ejecutarlos
en otra dirección. Se registran copias, transferencias indirectas, permisos y las
cinco fuentes locales del caso DIBENG. No se importan offsets ni certificados de Win9x.

[Auditoría de contratos y plantillas](windows-recovery/VGA-contract-audit.json).

## A/B aritmético y falso fallo de hilos

Se rebasaron solo las ventanas KERNEL32 de DIV10 (`0x4D922`, 11 bytes) y DIV100
(`0x4D8A6`, 9 bytes) sobre la KERNEL32 exacta del control v44. Se conserva su política
Interlocked previa; solo cambian esas ventanas y el checksum PE. Z3 comprueba todos
los registros y flags finales bajo la relación DIV y el contrato de entradas/ABI.

La sonda inicial tenía un error: aceptaba exclusivamente cero como retorno de
`WaitForMultipleObjects(..., TRUE, ...)`. El control devolvió 1 con ambos hilos
terminados, códigos de salida cero y contador 8.000. Para dos objetos, 0 y 1 son
éxitos documentados de wait-all. Se conserva el contraejemplo y se añade una regresión
que rechaza timeout, abandono y fallo, además de comprobar los códigos de salida.
[Contrato de WaitForMultipleObjects](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitformultipleobjects).

A y B corregidos pasan: Explorer, 5.999 entradas de la rutina, fechas, concurrencia,
permisos y COW. Los 239.960 bytes de resultados y guardas son idénticos
(SHA-256 `{ab['arms'][0]['output_sha256']}`). Los gráficos son originales en ambos brazos.
Las mediciones únicas de ticks del invitado, con carga variable del anfitrión, no
se presentan como una mejora reproducible de Windows ni como ciclos de Am386/486.

[Componente rebasado y pruebas](windows-recovery/arithmetic-AB/components/manifest.json).
[Regresión de la sonda](windows-recovery/arithmetic-AB/wait-oracle-fixed/regression.json).
[A/B corregido](windows-recovery/arithmetic-AB/comparison-fixed.json).

## Once alternativas y Pareto consciente de contratos

Se conservan 15 frentes: cinco CPUs por referencia estricta, ventana funcional del
mismo tamaño y redistribución funcional de la función. Las alternativas de 9 bytes
no se consideran insertables automáticamente en una ventana de 11 bytes.

| Modelo | Bytes, misma ventana | Ciclos ahorrados | Bytes, compacta | Ciclos ahorrados |
| --- | ---: | ---: | ---: | ---: |
{chr(10).join(table)}

Son diferencias medidas con PIT en los modelos de 86Box, con semillas restablecidas
en cada iteración y costes comunes del arnés. No son mediciones físicas ni ganancias
globales del sistema. No hay bytes reutilizables certificados por estas ventanas.
[Todos los puntos y contratos](contract-Pareto.json). [CSV](contract-Pareto.csv).

## Regresión SSA y auditoría cruzada

La regresión de estados antiguos/actuales de una arista pasa en diez paquetes,
diez pruebas por proyecto. El algoritmo antiguo falla el caso y el corregido usa
solo la versión actual de cada arista. Se distribuyeron herramientas y pruebas de
forma aditiva, sin reemplazar analizadores activos ajenos ni importar offsets,
costes o autorización de integración. Los 32 pilotos pasan sus precondiciones en
todas las entradas modeladas; eso no certifica todas las entradas indirectas.
[Transferencia SSA](SSA-edge-transfer.json).

La auditoría de NT4, XP y Server 2003 consideró 10.167 imágenes PE y encontró
181 importadores GDI, sin mezclas incompatibles en los archivos comprobados.
El barrido diferencial revisó 67.315 rutas, incluidas 1.056 nuevas o cambiadas,
sin nuevos importadores relevantes. Una imagen histórica NT4, SHA-256
`4d7294aee69ebd3a595ddaf200ee63a8d95f6b6807815f9829e6c284b34ce664`, no estuvo disponible;
dos incidencias del barrido diferencial corresponden a alias de esa misma imagen.
No se certifica ese archivo ausente.

Siete imágenes WIN32K de XP/Server 2003 exportan la API y pasan 42 pruebas locales
de su implementación, ABI y resultados. Los RVA son propios de cada versión:
XP `0xA5C94`, Server 2003 `0x1288A9` en los builds examinados. No se trasladan a otros builds.
Las 21 imágenes NT4 examinadas no la exportan. Se mantiene allí la política original;
esta auditoría no ha certificado una consulta pública equivalente ni modifica sus drivers.

[Importaciones](foreign-GDI-import-audit.json).
[Exclusión de fuente](foreign-GDI-import-resolution.json).
[Actualización del inventario](foreign-GDI-refresh/scan.json).
[Implementaciones por versión](foreign-EngQuery-tests.json).

## Pendiente antes de promover

Arranque y estabilidad prolongada de Windows en Am386/486; inicialización Windows
SMP real; cierre completo de consumidores de plantillas; contratos de ubicación y
entradas de alternativas compactas. El barrido general del corpus queda en su punto
persistente de 212 trabajos completados, sin convertir timeouts en pruebas.

La variante VGA está aislada del A/B aritmético. No se combinan componentes para
atribuir mejoras. Las ISO, los diagnósticos originales de la base y las referencias
estrictas se conservan. [Verificación de integridad](recovery-verification.json).
'''
    (O/'COMPROBACIONES-ES.md').write_text(report,encoding='utf-8');print('RECOVERY / ENGQUERY REPORT WRITTEN',flush=True)

if __name__=='__main__':main()
