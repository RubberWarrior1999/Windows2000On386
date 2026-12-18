"""Write evidence-based iteration notes and attach observed results to manifests."""
from pathlib import Path
import json
R=Path(__file__).resolve().parent
initial=json.loads((R/'reports/v3-shim-watch-16256/shim-analysis.json').read_text())
final=json.loads((R/'reports/v3-final-16256/capture.json').read_text())
stats=initial['stats'];assert stats['first_native_eip']==0x77f88006 and stats['xadd']>97000 and stats['cmpxchg']>44000
text=f'''WINDOWS 2000 SOBRE Am386DX40 — ITERACIONES 3 Y 4

La v3 instala un manejador #UD residente en ambos kernels SP4. Emula
XADD/CMPXCHG de 32 bits y BSWAP; INVLPG se sustituye por recarga de CR3.
Preserva las banderas aritméticas y el estado guardado, y permite una sola CPU
386 real. Instrucciones desconocidas y direcciones no admitidas conservan #UD.
Páginas ausentes o no escribibles pasan al #PF nativo antes de reintentar.

V3: 7.484 casos semánticos y de rechazo pasaron. La ISO se verificó en ambas
vistas ISO9660/Joliet; los CAB se expandieron y compararon con los kernels.
Se preservaron los payloads anteriores y los LBAs de arranque. El shim reside
antes de .reloc para sobrevivir al recorte que hace SETUPLDR.

EVIDENCIA DE ARRANQUE V3, PID 16256:
Se superó el XADD RVA DC69B de inicialización que detenía v2. En la captura
del primer fallo no atendido se habían emulado {stats['xadd']} XADD,
{stats['cmpxchg']} CMPXCHG y {stats['invlpg']} vaciados de TLB.
El primer #UD no atendido fue de usuario (CS=1B), EIP 77F88006:
NTDLL RVA 8006, bytes F0 0F B1 51 04, LOCK CMPXCHG [ECX+4],EDX.
Marco original: ECX=77FCE748, EAX=FFFFFFFF, EDX=0, ESPusuario=0015FCA0.
La ejecución final quedó en HAL EIP 803A8B8D; dos lecturas de RAM idénticas.
Esto NO demuestra una instalación completa de Windows 2000.

V4 extiende el despacho a sitios exactos de NTDLL, KERNEL32 y CSRSRV en sus
bases preferidas de esta ISO, y a NTFS, VIDEOPRT y VGA mediante la lista de
módulos cargados. Cada controlador exige nombre, checksum, tamaño, RVA y
bytes originales. Solo se permiten instrucciones que caben en una página y
datos RAM bajo 32 MiB; MMIO y operaciones no soportadas siguen por #UD.
El ESP de usuario se obtiene del campo explícito del marco. Se verifican
permisos de usuario de código y operandos. #PF usa errores 6/7 en usuario y
2/3 en kernel. El primer rechazo ahora guarda una copia de 128 bytes del
marco, además de EIP y dirección, para diagnosticar fallos en cascada.

Las ISOs y VMs v1/v2/v3 se conservan. Los scripts, manifiestos, ensamblador,
pruebas y capturas están en win2000-386-plan. Revisar los informes de cada
iteración para conocer qué se comprobó realmente en la VM.
'''
(R/'ITERACIONES-3-4-LEEME-ES.txt').write_text(text,encoding='utf-8')
m=json.loads((R/'reports/iteration3-vm.json').read_text());m.update(boot_observed=True,pid=16256,kernel_shim_executed=True,first_unhandled_eip='0x77f88006',first_unhandled_module='ntdll.dll',installation_complete=False,evidence='reports/v3-shim-watch-16256/shim-analysis.json');(R/'reports/iteration3-vm.json').write_text(json.dumps(m,indent=2))
print('V3 evidence and notes saved')
