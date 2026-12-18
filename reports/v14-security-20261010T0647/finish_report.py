from pathlib import Path
import sys,json,datetime,hashlib,tomllib
R=Path(__file__).resolve().parents[2];O=Path(__file__).resolve().parent
sys.path[:0]=[str(R),str(R.parent/'nt4-386-audit/tools/python'),str(R.parent/'xp486-cpuid/tools/python')]
import pefile,build_kernel_386 as builder
builder.ITERATION=14
analysis=json.loads((O/'analysis.json').read_text());validation=json.loads((O/'security-validation.json').read_text())
p=pefile.PE(str(O/'afd.sys'));items,rejected=builder.collect(p,True)
supplement={'afd_candidate_count':len(items),'afd_rejected_count':len(rejected),'afd_fault_candidate':[x for x in items if x['rva']==0x125e6],'security_route_evidence':{}}
for name,terms in {'syssetup.dll':['SceSetupSystemByInfName','scecli.dll','defltwk.inf'],'scesrv.dll':['ESENT.dll','JetInit','JetAttachDatabase']}.items():
 b=(R/'expanded/v14-stage'/name).read_bytes();supplement['security_route_evidence'][name]=[t for t in terms if t.encode() in b or t.encode('utf-16le') in b]
(O/'supplement.json').write_text(json.dumps(supplement,indent=2),encoding='utf-8')
report='''# Diagnóstico de Windows 2000 USP5.1 v14 en Am386DX40

Investigación solicitada para el 10 de octubre de 2026 a las 02:47 America/New_York. Solo lecturas del disco y de RAM; no se modificó, reinició ni pausó la VM.

## Estado observado

A las 02:47 la VM ya mostraba una pantalla azul: STOP 0x0000001E (0xC000001D, 0xFEBB35E6, 0, 0xFED9D764), KMODE_EXCEPTION_NOT_HANDLED, AFD.SYS, volcado físico completado. La captura de RAM registra el mismo bugcheck y verifica el shim residente v14. El proceso 86Box sigue abierto; el invitado está detenido por el bugcheck. Las estructuras de LSASS presentes no significan que siga ejecutándose.

Setup avanzó desde Installing Devices hasta tareas de red antes de caer: SETUPAPI.LOG pasó de 47536 a 58373 bytes y registra MS_TCPIP y RAS Async Adapter/netrasa.inf. SETUPACT.LOG pasó de 10224 a 11244 bytes; registra detección de red, audstub.sys y configuración de pantalla. CatRoot no cambió. No sabemos la hora exacta del fallo: ocurrió después de la observación de las 00:56 y antes de las 02:47.

## Fallo confirmado de AFD.SYS

La dirección 0xFEBB35E6 corresponde a RVA 0x125E6 con base 0xFEBA1000. Los bytes F0 0F C1 01 son `lock xadd dword ptr [ecx], eax`. Los 32 bytes desde la dirección del fallo coinciden entre RAM y AFD.SYS del disco. Checksum 0x20486, timestamp 0x48F70B9B; el módulo cargado coincide. XADD no está disponible en el 386.

AFD.SYS no tiene entradas en el manifiesto del shim v14. Su lista de controladores incluye únicamente ksecdd.sys, ntfs.sys, vga.dll, videoprt.sys y win32k.sys. Por ello el manejador deja pasar este #UD al tratamiento nativo, que termina en el bugcheck. Es una omisión de cobertura del parche, no una estimación basada en su lentitud. La instrucción es una forma de XADD de 32 bits que el recolector actual admite; no exige inventar otra semántica de emulación.

## Error anterior al configurar seguridad

SETUPERR.LOG conserva 1118 bytes, sin nuevas entradas desde la observación de las 00:56. SCESETUP.LOG conserva 286 bytes y termina en `Parsing template defltwk.inf.` El texto del error no incluye dirección o código de excepción. El viejo 0xC000001E de SHLWAPI 0x70AAB2DD sigue siendo de v13; no se atribuye a este arranque. La salida 1 de export/encinst tampoco demuestra la causa de seguridad.

Sin embargo, en la RAM guardada de las 00:55/00:56 se recuperó un EXCEPTION_RECORD con código 0xC000001E, dirección 0x701D0F4D y cero parámetros, en dirección física 0x75FCD4. Esa página solo se encuentra en el espacio de usuario de services.exe, VA 0x52ECD4, dentro de la pila 0x52C000–0x530000 del hilo 0xFF08C8A0. A continuación se conserva un CONTEXT válido (flags 0x1001F), CS 0x1B, SS 0x23, EIP 0x701D0F4D, ECX 0x70221168 y EAX 2. Los punteros al registro/contexto también aparecen juntos en la pila. No apareció este registro en la captura anterior de las 23:39.

La dirección coincide con ESENT.DLL, base preferida 0x70170000, RVA 0x60F4D, instrucción `lock xadd dword ptr [ecx], eax` (F0 0F C1 01). Las instrucciones anteriores cargan precisamente ECX=0x70221168 y EAX=2, concordando con el CONTEXT. Un retorno conservado apunta a 0x701B364E, también dentro de ESENT. El archivo exacto instalado coincide con la copia analizada, SHA256 c7394e9a1c7d1edabf4992c2efa596a1cd142048e8608dae2c401f33d76a6f38.

El recolector detecta y admite esta instrucción, pero `iteration14-site-validation.json` la lista como `unresolved`: el filtro de alcance desde funciones conocidas la eliminó. No figura en el manifiesto compilado. El fallo demuestra que esa exclusión está incompleta: una instrucción alcanzada en ejecución había quedado sin cobertura.

La ruta es coherente con el error de seguridad: SYSSETUP contiene las referencias SceSetupSystemByInfName, scecli.dll y defltwk.inf; SCECLI exporta SceSetupSystemByInfName; SERVICES importa SCESRV; SCESRV contiene referencias a ESENT.dll, JetInit y JetAttachDatabase. SCESRV estaba cargado en services.exe en la captura histórica. ESENT ya no aparece en la lista PEB de ese proceso y la página de código histórica no está residente/mapeada. Por ello no afirmamos una pila completa reconstruida ni la hora exacta de la excepción. La asociación con el error de seguridad es muy fuerte, pero falta reproducirla con una traza directa para cerrarla de manera definitiva. Sí queda confirmada una excepción histórica sobre XADD sin cobertura en ese proceso.

## Siguiente paso recomendado

Preparar una nueva iteración, conservando v14: admitir el sitio demostrado de ESENT con dirección/bytes exactos y revisar sus otros sitios descartados; agregar AFD.SYS al catálogo con identidad, tamaño/checksum y bytes exactos; revisar los demás controladores utilizados por la instalación de red. Probar la semántica, banderas, operandos y manejo de fallos antes de reemplazar el kernel en una copia. Después verificar que se completa la configuración de seguridad y que se supera la instalación de red. Esta investigación no aplicó esos cambios ni reinició el invitado.

## Reproducción y archivos

`investigate.py` compara AFD en disco/RAM, módulos cargados y logs; `scan_contexts.py` busca registros y reconstruye los espacios de procesos en tres capturas; `validate_security.py` verifica el CONTEXT, su pertenencia a la pila de SERVICES, la instrucción ESENT y su exclusión del catálogo. Resultados en analysis.json, exception-context-search.json, security-validation.json y supplement.json. RAM y metadatos en guest-ram.bin, capture.json, runtime-v14.json y gui-diagnosis.json. Snapshot de disco: reports/v14-watch-20261010T064742Z/disk.json. Las lecturas en vivo no se tratan como capturas atómicas; este volcado concreto dio dos hashes iguales y el guest ya había bugchecked.
'''
(O/'diagnostico.md').write_text(report,encoding='utf-8')
now=datetime.datetime.now(datetime.timezone.utc);local=now.astimezone()
runtime=json.loads((O/'runtime-v14.json').read_text());snap=json.loads((R/'reports/security-investigation-snapshot-output.txt').read_text(encoding='utf-8-sig'))
row={'utc':now.isoformat(),'local_time':local.isoformat(),'trigger':'scheduled_security_investigation_0247','snapshot':snap['snapshot'],'pid':27988,'ui':'BSOD STOP 0x1E (0xC000001D,0xFEBB35E6,0,0xFED9D764), AFD.SYS; physical memory dump complete','ui_verified':True,'paused_by_agent':False,'read_only':True,'live_snapshot_nonatomic':True,'installation_complete':False,'guest_bugchecked':True,'new_errors_observed':True,'new_error_details':['AFD.SYS RVA 0x125E6: lock xadd dword ptr [ecx],eax; bytes match disk and RAM; driver absent from v14 shim catalog'],'historical_security_exception':{'capture':'v14-user-check-20261010T0455','process':'services.exe','exception':'0xC000001E','ip':'0x701D0F4D','module':'ESENT.DLL','rva':'0x60F4D','instruction':'lock xadd dword ptr [ecx],eax','matching_context_recovered':True,'catalog_site_missing':True,'filter_reason':'unresolved','security_error_causal_link':'strong evidence, full call trace not available'},'stats':runtime['stats'],'bugcheck':runtime['bugcheck'],'live_v14_resident_shim_verified':runtime['v14_resident_shim_verified'],'report':str(O/'diagnostico.md'),'changed_log_count':len(snap['changed_logs']),'changed_catalogs':snap.get('changed_catalogs',[]),'last_database_catalog':'SP-FD72D.CAT','svcpack_position':324,'svcpack_entries_after':0,'conclusion':'Guest progressed into network installation then bugchecked on uncovered AFD XADD. Historical security failure strongly associated with uncovered ESENT XADD excluded as unresolved. No guest changes; scheduled investigation complete.'}
(O/'observation.json').write_text(json.dumps(row,indent=2),encoding='utf-8')
with (R/'reports/v14-scheduled-watch.jsonl').open('a',encoding='utf-8') as f:f.write(json.dumps(row,ensure_ascii=True)+'\n')
meta=json.loads((R/'reports/iteration14-vm.json').read_text());meta.update({'current_ui':row['ui'],'installation_complete':False,'guest_bugchecked':True,'last_observation_utc':now.isoformat(),'last_security_investigation':str(O/'diagnostico.md'),'left_running':False,'emulator_left_open':True})
(R/'reports/iteration14-vm.json').write_text(json.dumps(meta,indent=2),encoding='utf-8')
print(json.dumps({'report':str(O/'diagnostico.md'),'observation':str(O/'observation.json'),'afd_fault_candidate':supplement['afd_fault_candidate']},indent=2))
