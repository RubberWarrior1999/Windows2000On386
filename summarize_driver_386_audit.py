from pathlib import Path
import sys,json,collections,csv
R=Path(__file__).resolve().parent;O=R/'reports'/sys.argv[1]
sys.path[:0]=[str(R.parent/'nt4-386-audit/tools/python'),str(R.parent/'xp486-cpuid/tools/python')]
import pefile
data=json.loads((O/'inventory.json').read_text());mods=data['modules'];summary=data['summary']
rows=[];catalog=[]
for m in mods:
 useful=[s for s in m['sites'] if s['v14_coverage']=='not-covered']
 candidates=[]
 for s in useful:
  rows.append({'name':m['name'],'sha256':m['sha256'],'installed':m['installed'],'loaded_at_bsod':m['loaded_at_last_bsod'],'rva':s['rva_hex'],'bytes':s['bytes'],'asm':s['asm'],'evidence':s['evidence'],'current_emulator_form':s['current_emulator_form'],'data_directory_overlap':str(s['data_directory_overlap']),'sources':' | '.join(m['sources'])})
  if s['entry'] and not s['data_directory_overlap']:
   candidates.append(dict(s['entry'],evidence=s['evidence'],needs_context_validation=True))
 if candidates:
  pe=pefile.PE(m['binary']);rel={e.rva for block in getattr(pe,'DIRECTORY_ENTRY_BASERELOC',[]) for e in block.entries if e.type==3}
  for s in candidates:
   overlap=[a for a in range(s['rva']-3,s['rva']+s['size']) if a in rel]
   s['instruction_relocations']=overlap
   s['partial_relocation_overlap']=any(not (s['rva']<=a and a+4<=s['rva']+s['size']) for a in overlap)
   s['needs_relocated_byte_guard']=bool(overlap)
  catalog.append({'name':m['name'],'sha256':m['sha256'],'checksum':m['checksum'],'image_size':m['image_size'],'preferred_base':m['preferred_base'],'binary':m['binary'],'sources':m['sources'],'installed':m['installed'],'items':candidates})
with (O/'uncovered-sites.csv').open('w',newline='',encoding='utf-8-sig') as f:
 w=csv.DictWriter(f,fieldnames=list(rows[0]) if rows else ['name']);w.writeheader();w.writerows(rows)
(O/'candidate-catalog-not-applied.json').write_text(json.dumps({'status':'NOT_APPLIED_REVIEW_REQUIRED','note':'Exact instruction candidates retained even if indirect reachability unresolved. Not a drop-in runtime catalog: validate relocation guards, CS, operand RAM/MMIO/page boundaries, failure propagation and CPU feature gating. Driver loader allowlist also needs explicit update.','modules':catalog},indent=2),encoding='utf-8')
installed=[m for m in mods if m['installed']]
priority=sorted((m for m in installed if m['uncovered_supported_reached']),key=lambda m:(not m['loaded_at_last_bsod'],-m['uncovered_supported_reached'],m['name']))
summary['installed_driver_sys_images']=sum(m['name'].endswith('.sys') for m in installed)
summary['installed_images_with_uncovered_supported_reached']=len(priority)
summary['installed_uncovered_supported_reached']=sum(m['uncovered_supported_reached'] for m in installed)
summary['installed_loaded_uncovered_supported_reached']=sum(m['uncovered_supported_reached'] for m in installed if m['loaded_at_last_bsod'])
summary['installed_uncovered_by_op']=dict(collections.Counter(s['op'] for m in installed for s in m['sites'] if s['v14_coverage']=='not-covered' and not s['data_directory_overlap'] and s['evidence'] in ['control-flow-reached','observed-runtime-fault']))
summary['patch_candidate_modules']=len(catalog)
summary['patch_candidate_sites']=sum(len(m['items']) for m in catalog)
summary['patch_candidates_with_instruction_relocations']=sum(bool(s['instruction_relocations']) for m in catalog for s in m['items'])
assert not summary['source_errors'],summary['source_errors']
formats=json.loads((O/'media-format-check.json').read_text())
legacy=json.loads((O/'legacy-lz-sources.json').read_text())
assert all(x['exit']==0 for x in legacy)
assert {x['path'] for x in formats['unrecognized']}=={x['source'].removeprefix('iso:') for x in legacy}
assert any(m['name']=='nwfs.sys' and m['sha256']=='d14bc148baad26838ef063812463a6d0df98398ab6679ee8d9bc88a47aa8792c' for m in mods)
afd=next(m for m in installed if m['name']=='afd.sys')
site=next(s for s in afd['sites'] if s['rva']==0x125e6)
assert site['bytes']=='f00fc101' and site['v14_coverage']=='not-covered' and site['evidence']=='observed-runtime-fault'
assert any(s['v14_coverage']=='covered-exact-image' for m in installed for s in m['sites']), 'Coverage comparison failed to recognize existing exact driver sites'
summary['verification']={'afd_known_fault_found':True,'existing_exact_coverage_recognized':True,'source_errors':0,'unresolved_sites_preserved':True,'legacy_compression_audited':True}
(O/'summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
lines=['# Auditoría de instrucciones posteriores al 386 en controladores','',
 'Se leyó el disco v14 con FAT16 en modo rb y el CD sin montar ni modificar. Se incluyeron los controladores instalados, otros PE nativos (HAL, vídeo, teclados), DRIVER.CAB/SP4.CAB y variantes directas/UNIPROC del CD. Los kernels se excluyeron porque su shim ya se analiza por separado. No se modificó la VM ni se generó una ISO nueva.','',
 f"Se analizaron **{summary['unique_images']} imágenes únicas**, incluidas **{len(installed)} instaladas** ({summary['installed_driver_sys_images']} archivos .SYS). Las demás son variantes o controladores del medio/caché; no son todos controladores activos.",'',
 f"En los archivos instalados hay **{summary['installed_uncovered_supported_reached']} sitios de formas que el emulador actual admite**, observados en ejecución o alcanzados por el análisis de flujo, fuera de la cobertura v14, distribuidos en **{len(priority)} módulos**. Entre los módulos cargados al BSOD suman {summary['installed_loaded_uncovered_supported_reached']} sitios. Esto es un inventario de posibles rutas, no una predicción de cuántos fallos ocurrirían.",'',
 '## Prioridad: módulos instalados con sitios fuera de cobertura','',
 '| Módulo | Cargado al BSOD | Sitios sin cobertura con evidencia de flujo | Operaciones candidatas |','|---|---|---:|---|']
for m in priority:
 c=collections.Counter(s['op'] for s in m['sites'] if s['v14_coverage']=='not-covered' and s['current_emulator_form'] and s['evidence'] in ['control-flow-reached','observed-runtime-fault'] and not s['data_directory_overlap'])
 lines.append('| '+m['name']+' | '+('Sí' if m['loaded_at_last_bsod'] else 'No')+' | '+str(m['uncovered_supported_reached'])+' | '+', '.join(f'{k}: {v}' for k,v in c.items())+' |')
lines+=['','## Casos que requieren una decisión distinta','',
 'Se buscaron XADD, CMPXCHG, BSWAP, INVLPG, INVD/WBINVD, acceso a CR4, CMPXCHG8B, CPUID, MSR/TSC, CMOV y extensiones MMX/SSE. No todas esas instrucciones son del 486: algunas son posteriores. UD2 se registra aparte como trampa deliberada, no como algo que deba emularse. CPUID y ciertas instrucciones pueden formar parte de pruebas de características protegidas por un manejador de excepción. No deben sustituirse sin revisar su uso.','',
 'Se conservan las formas de 8/16 bits, prefijos y otros casos que el shim actual no admite. Emular una forma de 32 bits no cubre automáticamente las otras. Las coincidencias en tablas/datos o solo por búsqueda de opcode tienen menos confianza y permanecen separadas en el inventario.','',
 '## Evitar que vuelva a ocurrir por una omisión del inventario','',
 '1. Incluir explícitamente los nuevos módulos en la selección de controladores del constructor; agregar entradas al JSON por sí solo no basta. Mantener guardas de identidad, RVA, bytes y contexto.','2. No eliminar una instrucción solo porque el análisis desde exports/entrypoints no la alcanza. Conservarla para revisión y buscar llamadas indirectas. La excepción de ESENT confirmó precisamente ese límite.','3. Revisar primero los módulos cargados y la instalación de red; después los candidatos de disco/almacenamiento, Plug and Play y los demás controladores del medio.','4. Validar también límites de páginas, RAM frente a MMIO, operandos, flags, fallos y política de procesador. Probar ambas rutas de CMPXCHG y casos de excepción antes de construir y arrancar otra copia.','',
 '## Artefactos','',
 '`inventory.json` conserva variantes, hashes, instrucciones y evidencia. `uncovered-sites.csv` permite revisar cada omisión. `candidate-catalog-not-applied.json` prepara las formas admitidas para una futura iteración, sin aplicarlas. `esent-unresolved-followup.json` conserva los 52 sitios de ESENT que el filtro v14 excluyó. Los binarios extraídos se guardan con hash en el nombre para reproducir el análisis.','',
 'El análisis estático no garantiza descubrir todo código generado, todos los destinos indirectos ni todas las rutas condicionadas por hardware. El resultado sí evita depender únicamente del subconjunto de DLL/controladores que v14 había seleccionado.']
(O/'informe.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
print(json.dumps({'summary':summary,'top_priority':[{'name':m['name'],'sites':m['uncovered_supported_reached'],'loaded':m['loaded_at_last_bsod']} for m in priority[:18]],'report':str(O/'informe.md')},indent=2))
