"""Persist the serial-stall diagnosis from two read-only captures."""
from pathlib import Path
from datetime import datetime,timezone
import json
R=Path(__file__).resolve().parent
a=R/'reports/v17-stuck-check-20261011T235205Z'
b=R/'reports/v17-serial-confirm-20261011T235349Z'
first=json.loads((a/'serial-wait.json').read_text());last=json.loads((b/'serial-wait.json').read_text())
ra=json.loads((a/'runtime-v17.json').read_text());rb=json.loads((b/'runtime-v17.json').read_text())
assert ra['stats']==rb['stats'] and first['animation_position']==last['animation_position']==276
assert first['serial_port_base']==last['serial_port_base']=='0x3f8'
assert rb['animation_timer_live_period_ms']==200 and rb['bugcheck']==[0]*5
owners=[]
for folder in [a,b]:
 stage=json.loads((folder/'boot-stage.json').read_text())
 cap=json.loads((folder/'capture.json').read_text())
 owners.extend(stage['owners'][s['pc']]['name'] for s in cap['samples'])
assert all(x.lower() in ['hal.dll','serial.sys'] for x in owners)
snapshot=R/'reports/v17-watch-20261011T235318Z/disk.json'
disk=json.loads(snapshot.read_text())
obs=dict(utc=datetime.now(timezone.utc).isoformat(),iteration=17,pid=24344,
 phase='White Windows 2000 boot logo, blue bar stalled',snapshot=str(snapshot),
 capture=str(b/'capture.json'),runtime=str(b/'runtime-v17.json'),
 diagnosis='Persistent COM1 serial receive ISR activity; underlying UART/mouse cause not yet confirmed',
 evidence=dict(interval_start=first['utc'],interval_end=last['utc'],sample_count=len(owners),
 all_pc_samples_in_serial_or_hal=True,irql_first=first['irql'],irql_last=last['irql'],
 receive_count='0x400',receive_capacity='0x400',animation_position_unchanged=276,
 shim_stats_unchanged=True,changed_logs=len(disk['changed_logs']),changed_catalogs=len(disk['changed_catalogs'])),
 timer_period_ms=200,bugcheck=rb['bugcheck'],guest_modified=False,vm_restarted=False,
 installation_complete=False,read_only=True,live_reads_nonatomic=True)
(b/'observation.json').write_text(json.dumps(obs,indent=2))
with (R/'reports/v17-scheduled-watch.jsonl').open('a') as f:f.write(json.dumps(obs)+'\n')
report='''# v17: bloqueo del arranque en recepción serie

Se observaron dos capturas de la misma instancia 24344 (inicio 2026-10-11 19:31:59 America/New_York), a las 19:52:10 y 19:53:53. Las 48 muestras de PC quedaron en Serial.sys o HAL, dentro de la lectura/recepción serie. IRQL fue 23 en ambas capturas; la extensión de dispositivo 0xff0cd0f8 contiene base de puerto 0x3f8. El código residente consulta 0x3fd y recibe por 0x3f8. Hay retornos y ramas dentro del manejador: no se trata de una sola instrucción detenida.

El código muestra que el desplazamiento 0xf0 de la extensión es el conteo de recepción y 0x104 la capacidad; ambos contienen 0x400. El camino de búfer lleno sigue recibiendo. En una muestra inmediatamente posterior al retorno de la lectura de estado, EAX contiene 0x61, con el bit de datos disponibles presente. Esto es compatible con una recepción que no se vacía o se repone continuamente; no se ha identificado todavía la causa exacta dentro de la UART o del ratón emulado.

La posición de animación quedó en 276 y los doce contadores del shim permanecieron idénticos: ud_count=88418, XADD=58887, CMPXCHG=27595, INVLPG=1936; native_fallback, native_page_fault y CX8 en cero. Los registros de instalación y CatRoot no cambiaron respecto de la última observación. Solo aparece System, aún sin LSASS/Setup. No hay bugcheck, y el parche residente y su período de 200 ms siguen verificados.

Conclusión: existe evidencia fuerte de que el arranque está retenido por el manejador de recepción de COM1. No hay evidencia de una nueva excepción por instrucción de 486 durante este intervalo. Se conserva la hipótesis de incompatibilidad/configuración UART o ratón serie, sin atribuir causalidad definitiva al hardware, a la placa ni al parche de animación.

Prueba siguiente recomendada: conservar el disco actual y ensayar un arranque con ratón serie y COM1 temporalmente desactivados en la configuración del emulador; comparar si se abandona el ISR y aparecen SMSS/LSASS/Setup. Si no cambia, continuar con estado interno de UART y recursos IRQ/puertos. No se hicieron cambios de hardware, disco, RAM, controladores ni reinicios durante este diagnóstico.

Evidencia reproducible: capture.json, guest-ram.bin, runtime-v17.json, boot-stage.json y serial-wait.json en los directorios v17-stuck-check-20261011T235205Z y v17-serial-confirm-20261011T235349Z; lectura FAT16 en v17-watch-20261011T235318Z/disk.json. Inspectores: capture_startup.py, check_lsass_runtime_v17.py, inspect_v17_boot_stage.py e inspect_v17_serial_wait.py. Las lecturas en vivo no son atómicas.
'''
(b/'diagnostico.md').write_text(report,encoding='utf-8')
p=R/'reports/iteration17-vm.json';vm=json.loads(p.read_text());vm.update(last_observation=str(b/'observation.json'),last_phase=obs['phase'],installation_complete=False);p.write_text(json.dumps(vm,indent=2)+'\n')
print(json.dumps(obs,indent=2))
