"""Save verified v17 live observations without changing the running guest."""
from pathlib import Path
from datetime import datetime,timezone
import sys,json
R=Path(__file__).resolve().parent
label=sys.argv[1];out=R/'reports'/label
cap=json.loads((out/'capture.json').read_text())
run=json.loads((out/'runtime-v17.json').read_text())
samples=json.loads((out/'live-bootvid-samples.json').read_text())['samples']
assert cap['pid']==24344 and run['v17_resident_shim_verified']
assert run['animation_patch_resident_verified'] and run['animation_timer_live_period_ms']==200
snapshot=R/'reports/v17-watch-20261011T233319Z/disk.json'
assert snapshot.exists()
obs=dict(utc=datetime.now(timezone.utc).isoformat(),pid=cap['pid'],iteration=17,
 process_start_local='2026-10-11T19:31:59.0446186-04:00',
 phase='White Windows 2000 boot logo and blue progress bar, observed through sky',
 screenshot_observed=True,snapshot=str(snapshot),capture=str(out/'capture.json'),
 runtime=str(out/'runtime-v17.json'),period_ms=200,
 resident_patch_verified=True,installation_complete=False,
 bootvid_samples=sum(0xfc810000<=int(x['pc'],16)<0xfc813000 for x in samples),
 sample_count=len(samples),dpc_inactive_samples=sum(x['dpc_active']==0 for x in samples),
 bugcheck=run['bugcheck'],lsass_alive=run['lsass_alive'],
 live_read_nonatomic=True,previous_v16_preserved=True)
(out/'observation.json').write_text(json.dumps(obs,indent=2))
with (R/'reports/v17-scheduled-watch.jsonl').open('a') as f:f.write(json.dumps(obs)+'\n')
for filename in ['iteration17-summary.json','iteration17-vm.json']:
 p=R/'reports'/filename;data=json.loads(p.read_text())
 data.update(live_boot_verified=True,boot_observed=True,installation_complete=False,
             pid=cap['pid'],last_observation=str(out/'observation.json'))
 p.write_text(json.dumps(data,indent=2)+'\n')
summary=json.loads((R/'reports/iteration17-summary.json').read_text())
total=summary['test_cases']+sum(k['cases'] for k in summary['driver_matrix']['kernels'])
text=f'''# Windows 2000 386 v17: animación a 200 ms

Se cambió exclusivamente la llamada que programa el temporizador periódico de la animación de arranque, de 50 a 200 ms. El retardo inicial sigue en 50 ms. Se conservan registros, flags, argumentos y retorno. El shim de instrucciones, sus catálogos, relocaciones y política LFH permanecen idénticos a v16.

Las pruebas específicas del temporizador pasaron 384 casos en tres bases de carga. Las seis suites de regresión y la matriz completa de drivers pasaron: {total:,} casos en total. La matriz cubrió 2.323 sitios por kernel, 43 identidades de módulo y 87.980 casos. Esto no demuestra compatibilidad completa ni instalación terminada.

La nueva ISO fue validada mediante extracción ISO/Joliet y roundtrip de los CAB. El disco v17 se copió íntegramente del disco detenido v16 y se verificó byte por byte antes de aplicar el kernel. Todos los bytes fuera de la asignación del kernel quedaron iguales; no se compactaron ni borraron los sectores libres en la copia final. Se conservaron v16, catálogos, BOOT.INI, CMOS y hardware actual c747/Cirrus.

Arranque v17: PID 24344, inicio 11 de octubre a las 19:31:59 America/New_York. Se verificaron el shim, la llamada y el trampolín residentes, y el campo Period del temporizador contiene 200. Se observó el logo blanco y la barra azul. No hay bugcheck en esta captura.

En 120 muestras durante aproximadamente 12 segundos, {obs['bootvid_samples']} estaban en BOOTVID y {obs['dpc_inactive_samples']} tenían DPC inactivo. La medición previa de v16 tenía 118 de 120 muestras en BOOTVID y todas con DPC activo. Ahora hay ejecución del kernel entre dibujos, compatible con aliviar la saturación por animación. Estas muestras no miden el rendimiento total de instalación.

En la captura todavía solo aparece System: LSASS y Setup aún no se han iniciado. La instalación permanece incompleta. La VM queda encendida.

Evidencia: `{out}`; `iteration17-animation-build.json`, `iteration17-animation-tests.json`, `iteration17-summary.json`, `iteration17-driver-matrix-gate.json`, `iteration17-iso.json` e `iteration17-vm.json`.
'''
(R/'reports/iteration17-informe.md').write_text(text,encoding='utf-8')
print(json.dumps(obs,indent=2))
