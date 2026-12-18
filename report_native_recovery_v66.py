"""Write a final report only from completed, independently checked recovery evidence."""
import json
from pathlib import Path
from storage_budget_v66 import OUT

def main():
    folder=OUT/'boot-timer200'
    a=json.loads((folder/'recovery-analysis.json').read_text())
    assert a['status']=='PASS_ORIGINAL_ANIMATION_NATIVE_AUTOCHECK_COLD_WARM_DESKTOP_NATIVE_SHUTDOWN_AND_PERSISTENCE'
    final=json.loads((OUT/'slot-archives/v66-timer200-native-recovery-final.json').read_text())
    assert final['roundtrip_verified']
    protected=json.loads((folder/'protected-final.json').read_text())
    assert protected['all_expected_hashes_match']
    storage=json.loads((folder/'storage-final.json').read_text())
    comp=json.loads((OUT/'original-boot/component-comparison-final.json').read_text())
    assert not comp['changed'] and not comp['only_protected'] and comp['only_private']==['/WINNT.1/SYSTEM32/V66KRNL.EXE']
    samples=[json.loads(s) for s in (OUT/'storage-samples.jsonl').read_text().splitlines()]
    measured=[s for s in samples if 'project_allocated_or_upper_bound' in s]
    baseline=json.loads((OUT/'storage-working-baseline.json').read_text())
    limits=json.loads((OUT/'STORAGE-LIMITS.json').read_text())
    compatible=[s for s in measured if s['project_allocated_or_upper_bound']-s['project_net_growth_bytes']==baseline['allocated_or_upper_bound']]
    assert compatible
    largest_new=[r for r in storage['largest_new_or_grown_files'] if not r['path'].replace('\\','/').endswith('/vm/disk.img')]
    reused=[r for r in storage['largest_new_or_grown_files'] if r['path'].replace('\\','/').endswith('/vm/disk.img')]
    summary=dict(initial_free_bytes=limits['initial_free_bytes'],initial_free_source='STORAGE-LIMITS.json',later_inventory_baseline_free_bytes=baseline['free_bytes'],final_free_bytes=storage['free_bytes'],minimum_observed_volume_free_bytes=min([limits['initial_free_bytes']]+[s['free_bytes'] for s in samples]),maximum_observed_scoped_project_bytes=max([baseline['allocated_or_upper_bound']]+[s['project_allocated_or_upper_bound'] for s in compatible]),maximum_observed_project_net_growth_bytes=max([0]+[s['project_net_growth_bytes'] for s in compatible]),historical_wide_inventory_maximum_bytes=max(s['project_allocated_or_upper_bound'] for s in measured),incompatible_historical_inventory_samples_excluded=len(measured)-len(compatible),final_project_net_growth_bytes=storage['project_net_growth_bytes'],largest_new_or_grown_files=largest_new,reused_private_disks=reused,volume_changes_include_other_projects=True,scope=baseline['scope'],continuous_peak_not_measured=True)
    (folder/'storage-summary.json').write_text(json.dumps(summary,indent=2))
    gib=lambda x:f'{x/1e9:.2f} GB decimales ({x:,} bytes)'
    largest='\n'.join(f"| `{r['path']}` | {r['bytes']:,} | {r['allocated_or_upper_bound']:,} |" for r in largest_new[:10])
    times='\n'.join(f"| {label} | {r['sequence']} | {r['failures']} | {r['process_creation_FILETIME']} |" for label,r in [('Frío inicial',a['first_cold_boot']),('Frío tras apagado',a['second_cold_boot']),('Reinicio nativo',a['warm_boot'])])
    report=f'''# Windows 2000 Performance v66: recuperación nativa del Am386 DX-40

Estado: **las seis comprobaciones solicitadas pasaron** en 86Box 5.2, Am386 DX-40, 32 MiB, VGA y almacenamiento ISA IDE. Se reutilizó el mismo disco privado; no se crearon copias RAW completas adicionales.

## 1. Arranque frío con la animación original

`original-boot/run06` llegó al escritorio con el perfil de temporizador de 200 ms. El encabezado del logotipo coincide byte por byte con el checkpoint gráfico original y se observaron {a['first_cold_animation']['distinct_progress_bar_states']} estados distintos de la franja animada. `BOOTVID.DLL` y los recursos gráficos permanecen idénticos. `/NOGUIBOOT` está ausente.

## 2. Autochk normal

Se restauró `BootExecute` mediante la API nativa a `autocheck autochk *` (REG_MULTI_SZ, 42 bytes). Autochk ejecutó una comprobación real de D:, recuperó tres cadenas perdidas (196.608 bytes) y terminó; sus archivos recuperados se conservaron. Un arranque posterior mostró «The volume is clean» y «Windows has finished checking the disk». Se retienen el evento Winlogon 1001 y las capturas. No se falsearon las marcas de volumen limpio ni se forzó suciedad artificial para la demostración. SFCDisable permanece en 0.

## 3. Escritorio y comprobación funcional

Cada época de arranque tiene un proceso nuevo, creación independiente verificada desde RAM coherente, lectura de los mismos 48 archivos por API y por sectores, comparación de contenido, prueba GDI BitBlt con lectura de píxeles y consulta nativa de BootExecute. Cero errores.

| Época | Secuencia | Errores | Creación FILETIME del proceso |
| --- | ---: | ---: | --- |
{times}

## 4. Apagado nativo

Windows recibió ExitWindowsEx y alcanzó su pantalla auténtica «It is now safe to turn off your computer». Tres observaciones coherentes verificaron HAL HLT, IF=0, modo supervisor con paginación y marcas FAT limpias. Sólo después se cerró el emulador. En el primer cierre se comprobó además KiBugCheckData en cero, aunque faltó el evento 6006. En el cierre final el observador independiente sí verificó 6006 posterior a 6005; el vídeo completo coincide con la referencia auténtica de apagado seguro. La cobertura de 6006 no es uniforme en esta instalación y se conserva esa limitación. La evidencia directa está en `run06/native-clean-shutdown-qualified.json` y `run07/native-clean-shutdown-qualified.json`.

## 5. Reinicio con animación original

Desde el segundo escritorio se solicitó EWX_REBOOT. Se observaron la transición por firmware y una nueva época de Windows en el mismo proceso del emulador. La franja original tuvo {a['warm_animation']['distinct_progress_bar_states']} estados distintos y volvió al escritorio con las mismas comprobaciones funcionales correctas. El perfil de 200 ms se verificó en el código residente y en el temporizador real en cada checkpoint.

## 6. Persistencia e integridad

Los 48 archivos originales y los marcadores de las tres épocas permanecen exactos al terminar. Ambas FAT coinciden; no hay clusters compartidos, cadenas cortas, huérfanos, clusters de archivos marcados libres ni enlaces inválidos. SYSTEM, SOFTWARE, DEFAULT, SAM y SECURITY tienen cabeceras válidas y bins contiguos. El volumen quedó limpio. WIN32K.SYS mantuvo 1.650.448 bytes durante la campaña. Evidencia completa: `recovery-analysis.json`.

## Comparación con los checkpoints antiguos y causas

Se compararon {comp['compared_common_executables']} ejecutables comunes con el checkpoint v62 protegido: ninguno difiere en su contenido. La única adición dentro del árbol Windows es V66KRNL.EXE. BOOTVID, HAL, Autochk y el kernel de referencia se conservaron; el listado exacto está en `../original-boot/component-comparison-final.json`. Se volvió al mismo ejecutable 86Box 5.2 del checkpoint funcional y a su configuración de máquina. Las diferencias RTC de NVR se conservan documentadas. Esto no demuestra por sí solo una regresión de 86Box 7.0.

La FAT contenía cruces entre CSC y SYSTEM y otro par de archivos; se separaron conservando sus contenidos. Además, WIN32K.SYS había pasado de 1.650.448 a 1.769.472 bytes, sólo con ceros añadidos, invalidando su checksum PE. La observación rápida reveló C000021A con C000026C y reinicio, antes confundido con espera en BOOTVID. Se restauró únicamente el campo de longitud de cuatro bytes al valor exacto del checkpoint antiguo. El autor de esa modificación histórica sigue sin identificar: no se atribuye sin pruebas a Autochk ni a WFP. La asignación adicional aceptada por Autochk se conserva, sin recortarla como supuesta corrupción.

Una vez reparada la longitud, el kernel de referencia arrancó en frío con la animación. Su reinicio quedó acotado como resultado negativo tras 40 minutos: DPC gráfico activo en IRQL 2 y temporizador de 50 ms. La variante actual cambia sólo el periodo de ese temporizador a 200 ms; mantiene la animación y su contenido. La API documenta Period en milisegundos: [KeSetTimerEx, Microsoft](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kesettimerex). El ajuste no modifica el reloj global. No se concluye incompatibilidad de BOOTVID con el 386.

El perfil reutiliza 13 bytes de relleno de código y los clusters de una copia de kernel que ya existía. Conserva tamaños de archivo, secciones redondeadas y páginas. Tiene pruebas SMT frescas (dominio SAT, preservación de estado UNSAT, control negativo SAT) y 192 casos de ABI sobre los bytes exactos. El cambio de periodo es intencional; no se afirma equivalencia temporal con 50 ms ni una mejora general de rendimiento. Es una validación funcional en el emulador indicado, no certificación de hardware físico ni estabilidad prolongada.

También se corrigió un límite antiguo del instrumental: el controlador podía cerrar el emulador a los 1.800 segundos después de observar el tercer escritorio. Durante esta campaña se detuvo únicamente ese controlador, en una espera nativa verificada y con todos los hilos de la VM sin suspender; un lector adjunto obtuvo el tercer checkpoint coherente. El controlador se reanudó después del apagado nativo y cierre del emulador. La primera lectura adjunta encontró una página aún no residente, se conservó el intento y se añadió la espera por contenidos reales. Un verificador auxiliar posterior encontró el proceso ya cerrado; el certificado válido es el emitido previamente por el observador independiente. No se inventaron bytes ni se reinició artificialmente la VM. Los dos lectores, sus fuentes y sus resultados se conservan por separado en `run07`; el análisis final verifica su unión, sin reescribir el resultado del controlador original.

## Disco conservado y reproducción

Disco reparado: `{a['private_disk']}`.

SHA-256 final: `{final['disk_SHA256']}`.

Kernel seleccionado: V66KRNL.EXE, SHA-256 `{a['core_hashes']['V66KRNL.EXE']}`. NTOSKRNL.EXE de referencia se preserva con SHA-256 `{a['core_hashes']['NTOSKRNL.EXE']}`. BOOT.INI usa `/fastdetect /BASEVIDEO /SOS /KERNEL=V66KRNL.EXE`, sin `/NOGUIBOOT`.

El manifiesto CAS `v66-timer200-native-recovery-final-disk-CAS.json` y los sidecars de configuración/NVR permiten reconstruir el estado exacto con bloques comprimidos y verificación de vuelta. Se guardaron también los estados negativos. El maestro y la ISO protegidos coinciden con sus hashes iniciales (`protected-final.json`). No se descargaron medios ni se regeneraron discos históricos.

La sonda de comprobación queda instalada como instrumental de investigación; tras los tres marcadores finaliza sin solicitar otro apagado automático. Para repetir esta campaña hay que usar su receta y un espacio nuevo de marcadores, conservando los anteriores.

## Almacenamiento

| Medición | Valor |
| --- | ---: |
| Libre inicial | {gib(summary['initial_free_bytes'])} |
| Libre final | {gib(summary['final_free_bytes'])} |
| Mínimo libre observado del SSD | {gib(summary['minimum_observed_volume_free_bytes'])} |
| Máximo observado del proyecto dentro del ámbito medido | {gib(summary['maximum_observed_scoped_project_bytes'])} |
| Máximo del inventario histórico amplio, con otra base | {gib(summary['historical_wide_inventory_maximum_bytes'])} |
| Máximo crecimiento neto observado | {gib(summary['maximum_observed_project_net_growth_bytes'])} |
| Crecimiento neto final | {gib(summary['final_project_net_growth_bytes'])} |

Se trata de máximos de muestras, no de un pico continuo medido. El espacio libre inicial procede del registro inicial STORAGE-LIMITS, anterior al inventario posterior. El crecimiento neto y su máximo sólo comparan inventarios con la misma base de trabajo; las muestras antiguas de ámbito amplio se indican por separado. El espacio global del SSD también cambia por los demás proyectos. El ámbito y las muestras están en `storage-summary.json` y `../storage-samples.jsonl`. El RAW reutilizado figura separado de los archivos nuevos: tiene 2.265.661.440 bytes lógicos y unos 760.754.176 bytes asignados. Se comprimieron pruebas históricas con verificación y se conservaron sus hashes; no se eliminaron evidencias únicas. El límite final autorizado por el usuario es 10 GB de crecimiento neto; se mantiene una reserva de 10 GB libres y la comprobación periódica cada 300 segundos.

Archivos nuevos o crecidos más grandes (tamaño lógico y asignación medida o cota superior):

| Archivo | Bytes lógicos | Bytes asignados/cota |
| --- | ---: | ---: |
{largest}
'''
    (folder/'RESULTADO-ES.md').write_text(report,encoding='utf-8')
    queue_path=OUT/'obligation-queue.json';queue=json.loads(queue_path.read_text())
    for row in queue['queue']:
        if row['id']=='FS-CSC-82-2239':
            row.update(status='CLOSED_NATIVE_AUTOCHECK_CLEAN_FAT_AND_COLD_WARM_PERSISTENCE_PASS',pending=[])
            row['closed']=list(dict.fromkeys(row['closed']+['Native BootExecute restored','Actual Autochk completed; recovered chains retained','Final clean FAT and48 files exact across cold and warm boots']))
        if row['id']=='BOOT-NTOS-CHS':
            row['status']='LOW_LBA_TIMER200_ORIGINAL_ANIMATION_COLD_WARM_DESKTOP_PASS'
            row['additional_evidence']=list(dict.fromkeys(row['additional_evidence']+['Recovery profile retains original animation and native Autochk; final report boot-timer200/RESULTADO-ES.md']))
    for identifier,status,evidence in [('WIN32K-EOF','CLOSED_EXACT_ORIGINAL_LENGTH_AND_CHECKSUM_RESTORED_WRITER_UNKNOWN','original-boot/win32k-length-repair.json'),('BOOT-ANIMATION-TIMER200','CLOSED_COLD_WARM_FUNCTIONAL_NATIVE_STOP_PERSISTENCE_PASS','boot-timer200/recovery-analysis.json')]:
        matches=[x for x in queue['queue'] if x['id']==identifier]
        assert len(matches)<=1
        if matches: matches[0].update(priority=1,status=status,evidence=evidence)
        else: queue['queue'].append(dict(id=identifier,priority=1,status=status,evidence=evidence))
    queue_path.write_text(json.dumps(queue,indent=2))
    print('FINAL_RECOVERY_REPORT_WRITTEN',flush=True)

if __name__=='__main__':main()
