from pathlib import Path
import sys,json,re,hashlib,datetime
O=Path(__file__).resolve().parent;R=O.parents[1]
sys.path[:0]=[str(R.parent/'nt4-386-audit'),str(R.parent/'xp486-cpuid/tools/python')]
from inspect_installed_boot import FAT16
import pefile,capstone
f=FAT16(R/'vm/windows2000-386-v17/windows2000-v17-2gb.img')
try:
    b=f.content('/WINNT.1/SYSTEM32/TXFAUX.DLL')
    (O/'TxfAux.dll').write_bytes(b)
    dmp='/DOCUME~1/ALLUSE~1.1/DOCUME~1/DRWATSON/USER.DMP'
    dump=f.content(dmp);(O/'user.dmp').write_bytes(dump)
finally:f.close()
pe=pefile.PE(data=b);base=0x6de80000;address=0x6de8c060;rva=address-base
code=pe.get_data(rva,32)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
ins=[dict(address=hex(i.address),bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str) for i in md.disasm(code,address)]
assert code[:4]==bytes.fromhex('f00fb111')
log=(O/'DRWTSN32.LOG.txt').read_text(encoding='utf-8')
assert 'dllhost.exe (pid=348)' in log and 'eip=6de8c060' in log
report=dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),process='dllhost.exe',guest_pid=348,
 exception_code='0xc000001e',address=hex(address),module='TxfAux.dll',base=hex(base),rva=hex(rva),
 sha256=hashlib.sha256(b).hexdigest(),size_of_image=hex(pe.OPTIONAL_HEADER.SizeOfImage),checksum=hex(pe.OPTIONAL_HEADER.CheckSum),
 function_from_watson='WorkerQueueItem::QueueTo',instructions=ins,
 registers={'eax':'0x00000000','ecx':'0x6dedc81c','edx':'0x00000244','eflags':'0x00000212'},
 stack_from_watson=['txfaux!WorkerQueueItem::QueueTo','comsvcs!Ordinal7'],
 user_dump_sha256=hashlib.sha256(dump).hexdigest(),live_snapshot_nonatomic=True,read_only=True)
(O/'address-identification.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
snapshot=R/'reports/v17-watch-20261012T115836Z/disk.json';s=json.loads(snapshot.read_text())
row=dict(utc=report['utc'],iteration=17,pid=24344,snapshot=str(snapshot),evidence=str(O),
 phase='Installing Components: Program Error dllhost.exe',new_error='COM+ 0x80080005; dllhost 0xc000001e at TxfAux.dll+0xc060: lock cmpxchg dword ptr [ecx], edx',
 changed_logs=[dict(path=x['path'],before_size=x['before']['size'],after_size=x['after']['size']) for x in s['changed_logs']],
 visible_bsod=False,guest_input_sent=False,read_only=True,automation_status='PAUSED')
(O/'observation.json').write_text(json.dumps(row,indent=2),encoding='utf-8')
with (R/'reports/v17-scheduled-watch.jsonl').open('a',encoding='utf-8') as h:h.write(json.dumps(row)+'\n')
(O/'diagnostico.md').write_text('''# Error de dllhost durante configuración de COM+

Ventana observada: Program Error, dllhost.exe; Windows informa que cerrará el proceso y crea un registro. No hay BSOD visible. No se respondió al diálogo ni se cambió la VM.

Dr. Watson identifica dllhost.exe PID invitado 348, excepción 0xc000001e, EIP 0x6de8c060, función txfaux!WorkerQueueItem::QueueTo; la siguiente entrada de pila es comsvcs!Ordinal7. La fecha 1992 del registro corresponde al reloj del invitado, no a la hora real.

TxfAux.dll tiene base 0x6de80000; RVA 0xc060. El binario exacto del disco contiene F0 0F B1 11: lock cmpxchg dword ptr [ecx], edx. Dr. Watson muestra esos mismos bytes repartidos por su decodificación antigua defectuosa. Es otra instrucción CMPXCHG de 486 en la misma DLL ausente del catálogo v17, distinta del sitio previo MSDTC RVA 0xcb45. El registro incluye EAX=0, ECX=0x6dedc81c, EDX=0x244, EFLAGS=0x212.

SETUPERR.LOG creció de 1847 a 2118 bytes y registra COM+ 0x80080005 Server execution failed: no pudo llenar LocalComputer. La pila y el contexto respaldan un fallo directo de TxfAux al ejecutar CMPXCHG durante COM+, sin necesidad de atribuirlo solamente al fallo previo de MSDTC.

Se preservaron captura de ventana, RAM no atómica, registro de Watson redactado, user.dmp y DLL exacta. address-identification.json contiene hashes, contexto y desensamblado; analyze_dllhost.py reproduce la identificación a partir del registro preservado y el disco leído en rb.

Siguiente corrección propuesta: validar los sitios ejecutables de TxfAux y añadir cobertura con guardia de identidad/bytes/relocaciones al constructor; probar CMPXCHG exitoso y fallido, registros/flags, atomicidad UP, accesos inválidos y límites de página. Validar una nueva iteración sobre copia preservada. No se aplicaron parches ni reinicios. Llegar al escritorio no equivaldría a tener COM+ y MSDTC correctamente instalados.
''',encoding='utf-8')
print(json.dumps(report,indent=2))
