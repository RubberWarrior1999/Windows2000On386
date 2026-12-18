"""Record the user-selected Logitech serial mouse trial, observation only."""
from pathlib import Path
from datetime import datetime,timezone
import json
R=Path(__file__).resolve().parent
first=R/'reports/v17-logitech-check-20261011T235723Z'
last=R/'reports/v17-logitech-followup-20261011T235833Z'
runtime=json.loads((last/'runtime-v17.json').read_text())
serial=json.loads((last/'serial-wait.json').read_text())
stage=json.loads((last/'boot-stage.json').read_text())
cap=json.loads((last/'capture.json').read_text())
assert all(stage['owners'][s['pc']]['name'].lower() in ['serial.sys','hal.dll'] for s in cap['samples'])
assert serial['animation_position']==276 and serial['device_fields']['0xf0']==serial['device_fields']['0x104']=='0x400'
current_mouse=next(l.split('=',1)[1].strip() for l in (R/'vm/windows2000-386-v17/86box.cfg').read_text().splitlines() if l.startswith('mouse_type ='))
obs=dict(utc=datetime.now(timezone.utc).isoformat(),iteration=17,pid=24344,
 phase='Boot logo; serial receive loop recurred after user changed mouse to Logitech',
 mouse_at_first_observation='ltserial',mouse_at_report_creation=current_mouse,snapshot=str(R/'reports/v17-watch-20261011T235858Z/disk.json'),
 capture=str(last/'capture.json'),runtime=str(last/'runtime-v17.json'),
 serial_analysis=str(last/'serial-wait.json'),guest_restart_inferred_from_reset_counters=True,
 agent_restarted_vm=False,guest_modified_by_agent=False,
 port=serial['serial_port_base'],irql=serial['irql'],animation_position=276,
 buffer_count=1024,buffer_capacity=1024,pc_samples_in_serial_or_hal=24,
 timer_period_ms=runtime['animation_timer_live_period_ms'],bugcheck=runtime['bugcheck'],
 installation_complete=False,read_only=True,live_reads_nonatomic=True)
(last/'observation.json').write_text(json.dumps(obs,indent=2))
with (R/'reports/v17-scheduled-watch.jsonl').open('a') as f:f.write(json.dumps(obs)+'\n')
(last/'diagnostico.md').write_text('''# Prueba con ratón Logitech serie

El usuario cambió Microsoft a Logitech; la configuración persistida muestra mouse_type=ltserial. El PID del emulador se conserva, pero los contadores pasaron de 88418 a 49296 y la barra retrocedió: evidencia compatible con reinicio del invitado al aplicar el cambio, no con salida espontánea del bucle anterior.

A las 19:57:27 America/New_York había ejecución de kernel y BOOTVID, sin muestras en Serial.sys. A las 19:58:38 volvió el mismo estado: las 24 muestras en Serial.sys/HAL, IRQL 23, COM1/base 0x3f8, recepción 1024/1024, estado leído 0x61 y animación en 276. Los contadores del shim retornaron exactamente a los del bloqueo anterior. No hay bugcheck; temporizador residente de 200 ms verificado; solo aparece System. Logs y CatRoot sin cambios.

Conclusión: cambiar la marca del ratón serie no evitó la reproducción del bloqueo. No permite concluir si la causa precisa es UART, conflicto de recursos, interacción del ratón o comportamiento del controlador. La siguiente prueba discriminante es arrancar sin ratón serie y sin COM1, preservando disco y configuración. No se hicieron cambios ni reinicios por parte del agente.
''',encoding='utf-8')
p=R/'reports/iteration17-vm.json';v=json.loads(p.read_text());v.update(last_observation=str(last/'observation.json'),last_phase=obs['phase']);p.write_text(json.dumps(v,indent=2)+'\n')
print(json.dumps(obs,indent=2))
