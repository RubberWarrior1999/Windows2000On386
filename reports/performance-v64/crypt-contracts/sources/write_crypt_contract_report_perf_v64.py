"""Seal this bounded investigation; do not create or modify OS media."""
import hashlib,json,shutil,zipfile
from pathlib import Path
from perf_storage_v59 import R,sha

O=R/'reports/performance-v64/crypt-contracts'

def main():
    scan=json.loads((O/'system-module-candidates-r2.json').read_text());r=json.loads((O/'system-module-contracts-r3.json').read_text());b=json.loads((O/'byte-model.json').read_text());component=json.loads((O/'component-tests-r2.json').read_text());enc=json.loads((O/'encoding-proofs.json').read_text());refs=json.loads((O/'references.json').read_text())
    assert component['normal_cases']==2048 and len(component['transparent_retry_tests'])==2
    assert all(s['offline_relocation_contract_closed'] and not s['integration_approved'] for s in r['sites'])
    sources=['inspect_crypt_contracts_perf_v64.py','crypt_source_details_perf_v64.py','crypt_byte_contract_perf_v64.py','crypt_reference_contract_perf_v64.py','interlocked_contract_scan_perf_v64.py','interlocked_relocation_contract_perf_v64.py','interlocked_encoding_proofs_perf_v64.py','test_crypt_component_perf_v64.py','test_crypt_contracts_perf_v64.py','write_crypt_contract_report_perf_v64.py']
    for name in sources:shutil.copyfile(R/name,O/'sources'/name)
    # Retain the earlier component-test source only if its actual hash is recovered.
    old=(R/'test_crypt_component_perf_v64.py').read_text()
    old=old.replace(',fault=False,resume=False):',',fault=False):')
    begin=old.index('        if fault and resume:');end=old.index('        if not fault:',begin);old=old[:begin]+old[end:]
    old=old.replace('faults=[];resumes=[]','faults=[]')
    begin=old.index('        x=a.run(count,0,False,0,True,True)');end=old.index('    record=dict(',begin);old=old[:begin]+old[end:]
    old=old.replace('transparent_retry_tests=resumes,faults_repaired_or_resumed=True','faults_repaired_or_resumed=False')
    old=old.replace("(OUT/'component-tests-r2.json')","(OUT/'component-tests.json')").replace("'CPL3 comparisons; 2 frozen faults and 2 transparent retries; Windows contracts open'","'CPL3 comparisons; 2 frozen read faults; contracts open'")
    wanted=json.loads((O/'component-tests.json').read_text())['test_source_SHA256'];restored=False
    for payload in [old.encode(),old.replace('\n','\r\n').encode()]:
        if hashlib.sha256(payload).hexdigest()==wanted:(O/'sources/test_crypt_component-r1.py').write_bytes(payload);restored=True;break
    media=[(R/'reports/performance-v59/windows/v62-native-resume/vm/disk.img','71bd4ea06c53a3ea1a15dc2a3d25f5565853a21fe7e484c7ee5938adee266ba3'),(R.parent/'Windows 2000 - 386 installer v43 experimental.iso','b7b54cff46ba4a757c3f65923e67b9084da9a66931fd0697750c20883269493e')]
    protected=[]
    for path,expected in media:
        digest=sha(path);assert digest==expected,(path,digest);protected.append(dict(path=str(path),SHA256=digest,bytes=path.stat().st_size));print('PROTECTED_HASH_PASS',path.name,flush=True)
    snapshot=[]
    for source in sorted({x['image'] for x in scan['sites']}):
        path=Path(source);snapshot.append(dict(path=str(path),SHA256=sha(path)))
    gates=dict(normal_byte_model='conditional proofs, not global certification',object_ownership=False,stack_aliases_all_reachable_paths=False,all_indirect_entries=False,custom_exception_consumers=False,Windows_COW_concurrency=False,Ring3_PIT_cycles=None,Windows_AB=False,integrated_DLLs=0,certified_bytes=0,assigned_bytes=0,reused_bytes=0)
    verification=dict(protected_media=protected,source_images=snapshot,tests=dict(command='python -m unittest test_crypt_contracts_perf_v64 test_perf_v64 -v',observed_tests=26,observed_result='PASS',note='Result observed from the completed tool run before generating this report.'),source_files={name:sha(R/name) for name in sources},earlier_component_source_recovered_by_SHA256=restored,gates=gates,production_promoted=False)
    (O/'verification.json').write_text(json.dumps(verification,indent=2))
    lines=['# Windows 2000 Performance v64: contratos de CRYPT32 y módulos similares','',
        'Estado: investigación de solo lectura terminada para este lote. Cero DLL integradas, cero bytes certificados, asignados o reutilizados. Strict, la ISO v43 y el checkpoint funcional no se modificaron. Los hashes completos de la ISO y del checkpoint vuelven a coincidir; véase `verification.json`.','',
        '## Contratos de CRYPT32','',
        'Imagen exacta: SHA-256 `'+b['source_SHA256']+'`. Ventana RVA `0xD56A`, retorno común `0xD570`. KERNEL32 activo: `'+b['API_source_SHA256']+'`.','',
        '```asm','; Original, 6 bytes: 8D 46 0C 50 FF D7','lea eax,[esi+0Ch]','push eax','call edi','; Propuesta, 6 bytes: 8D 4E 0C F0 FF 01','lea ecx,[esi+0Ch]','lock inc dword ptr [ecx]','; Continuación conservada','mov eax,[esi+14h]','test byte ptr [eax+0Ch],4','```','',
        'Se mantienen el tamaño total, la dirección de la continuación y las rutas posteriores, sin NOP ni saltos añadidos. No se mantienen las fronteras internas ni la traza TF/#DB original; ese cambio está admitido en Performance. El funcionamiento de la depuración del código modificado sigue pendiente de pruebas.','',
        '- El modelo Z3 de memoria byte a byte incluye los ocho bytes escritos por PUSH y CALL, alias parciales y desbordamiento de direcciones de 32 bits. Cinco consultas UNSAT demuestran igualdad bajo sus precondiciones; tres consultas SAT conservan los contraejemplos de alias del contador, del campo leído y del byte probado con esas sombras de pila.',
        '- Se comparan los ocho registros completos y las cinco banderas definidas por TEST. AF queda indefinida tras TEST. Los bits de control no se alteran mediante CLI, POPFD ni cambios de privilegio en la alternativa.',
        '- 2.048 comparaciones CPL3 de los bytes reales, con ambas ramas de la función, límites aritméticos, valores aleatorios reproducibles y DF/flags de entrada variados: PASS. Se comparan registros, banderas definidas y eventos de datos fuera de la pila.',
        '- Dos fallos de lectura congelados coinciden en dirección, anchura e instrucción; EAX puede diferir, y CF difiere en un caso. Dos reparaciones transparentes fuera del hook y reintentos de la MOV común convergen sin repetir el incremento.',
        '- Estas pruebas usan Unicorn, donde el XADD original se ejecuta directamente. No prueban el manejador #UD del Am386, sus costes, Windows SEH/COW, concurrencia, APC ni recuperación real de fallos del sistema operativo.','',
        'La diferencia temporal de EAX/CF no implica por sí sola rechazar Performance: los reintentos transparentes probados convergen. Falta cerrar que los manejadores y observadores alcanzables no consumen esas diferencias de forma funcional.','',
        '### Entradas, origen del objeto y observadores','',
        f'CFG recuperado desde {refs["root_count"]} raíces PE/exportadas: {refs["decoded_instructions"]:,} instrucciones, sin solapamientos ni presupuesto pendiente. Se confirman doce llamadas directas al auxiliar RVA `0xD55C`. No aparecen entradas directas recuperadas, punteros absolutos ni referencias reubicadas al interior de la ventana. Esto no cierra los saltos indirectos: quedan 24 transferencias indirectas inventariadas, incluidos saltos por IAT y tablas de saltos.','',
        'Las tres exportaciones CertDuplicateCertificateContext, CertDuplicateCRLContext y CertDuplicateCTLContext comparten RVA `0xFF14`. Esa envoltura recibe un puntero público, resta `0x30` y llama al auxiliar. Por tanto, enumerar sus doce llamadas internas no demuestra que todos los objetos provengan de una asignación validada ni que estén separados de toda pila relevante. Se identificó una ruta de asignación en `0x16F77 -> 0x4B90`, sin atribuirle dominancia sobre todos los consumidores.','',
        'La documentación de Microsoft describe la duplicación como incremento del contador y retorno del mismo contexto; se usa como orientación semántica, no como prueba del diseño privado del heap de Windows 2000. La disponibilidad en esta compilación se confirma mediante sus exportaciones reales. Fuentes: [CertDuplicateCertificateContext](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certduplicatecertificatecontext), [operaciones con certificados](https://learn.microsoft.com/en-us/windows/win32/seccrypto/operations-with-certificates).','',
        'Quedan abiertos: propiedad y vida de todos los objetos; exclusión de alias con las sombras retiradas; permisos/COW y páginas de guarda de la pila; entradas indirectas; consumidores personalizados de contextos; observadores concurrentes del código o de la pila; pruebas reales de reparación/reanudación y medición Ring 3. No se interpreta un contraejemplo arquitectónico como prueba de que ese estado sea alcanzable en una carga válida.','',
        '## Contratos similares en otros módulos del sistema','',
        f'Barrido de {scan["unique_observed_callsites"]} sitios observados de {scan["source_modules"]} módulos extraídos del sistema activo. Cincuenta sitios de dieciséis módulos superan el criterio sintáctico acotado de redefinición de EAX y CF antes de uso. Se generan alternativas para {r["normal_sites"]} sitios de doce módulos; catorce quedan diferidos por codificación o resolución de llamada, sin declararlos inviables.','',
        f'Las {enc["unique_encoding_pairs"]} parejas de codificaciones únicas tienen pruebas Z3 de preparación del puntero, dirección/anchura del RMW, ECX y registros preservados: {len(enc["bindings"])} alternativas vinculadas a SHA-256 y RVA. Incluyen MOV a ECX, LEA, SIB sin índice y desplazamientos explícitos de cero. Cada preferencia de tamaño es independiente del coste: todavía no hay medidas de ciclos para estas variantes.','',
        '| Módulo | Sitios con alternativa de tamaño exacto y reubicación simulada |','|---|---:|']
    for name,count in sorted(r['modules'].items()):lines.append(f'| {name} | {count} |')
    lines+=['','No se traslada el certificado de CRYPT32 a esos módulos. Las pruebas de vivacidad son locales y condicionadas a sus entradas; la propiedad de objetos, memoria, excepciones, ABI, observadores y concurrencia se mantienen como obligaciones independientes. Los módulos son los asociados a la captura congelada, no todo el corpus instalado.','',
        '### Reubicaciones y controles negativos','',
        'Las 36 propuestas exactas conservan sus direcciones posteriores. Para 35 se identifica una entrada HIGHLOW del operando absoluto del CALL [IAT] eliminado: hay que convertirla en relleno IMAGE_REL_BASED_ABSOLUTE, manteniendo el bloque de reubicación. Se simularon 108 cargas: dirección preferida, `0x50000000` y `0x10000000`. No hubo diferencias de imagen fuera de la ventana y de la entrada de reubicación autorizadas. Los 35 controles negativos que conservan HIGHLOW corrompen la alternativa al reubicar, tal como debe detectar la regresión. No se escribieron DLL experimentales.','',
        '### Prioridad observada','',
        'Las siguientes cifras son entregas #UD de una captura, agrupadas mediante las correspondencias de módulos del estado congelado. No equivalen a llamadas completadas, no certifican generaciones históricas y no permiten calcular ciclos ahorrados sin medir el camino completo.','',
        '| Módulo | RVA de la propuesta | Entregas #UD asociadas | Bytes |','|---|---:|---:|---:|']
    for site in sorted(r['sites'],key=lambda x:-x['observed_UD_deliveries'])[:12]:lines.append(f'| {site["module"]} | `0x{site["RVA"]:X}` | {site["observed_UD_deliveries"]} | {site["proposal"]["old_bytes"]} -> {site["proposal"]["new_bytes"]} |')
    lines+=['','Se retienen los rechazos por resultado vivo: CRYPT32 retorno `0x9438` y RPCRT4 retorno `0xC2C4` prueban EAX inmediatamente. No se reemplaza una operación que devuelve un valor linealizado por INC/DEC seguido de una lectura independiente.','',
        '## Validación y reproducción','',
        '26 regresiones: PASS. Se reproducen las consultas Z3 por contenido y SHA-256, los alias SAT, las entradas públicas, la vivacidad parcial de EAX, el uso prematuro de CF, la dirección efectiva de los RMW, las reubicaciones y sus controles negativos. Se mantienen separadas las pruebas de componente y las del sistema operativo.','',
        'Desde la raíz del proyecto y con sus dependencias locales ya instaladas:','',
        '```powershell','python crypt_byte_contract_perf_v64.py','python crypt_reference_contract_perf_v64.py','python interlocked_contract_scan_perf_v64.py','python interlocked_encoding_proofs_perf_v64.py','python interlocked_relocation_contract_perf_v64.py','python test_crypt_component_perf_v64.py','python -m unittest test_crypt_contracts_perf_v64 test_perf_v64 -v','```','',
        'Los escáneres consumen las imágenes y `callers/result.json` de la captura v64 existente; no arrancan Windows ni regeneran discos o ISO. El lector inicial de llamadas y su captura se conservan como evidencias previas. Las fuentes de este lote están copiadas en `sources/`; los resultados iniciales r1 se conservan. Las consultas están en `proofs/`, con hashes dentro de los JSON.','',
        'La guía existente `documentation/maintenance-20261205-v62-cleanup/REGENERACION-Y-LIMPIEZA.md` sigue siendo el procedimiento para recuperar medios anteriores. Este lote no crea medios y no sustituye esa guía ni sus manifiestos CAS.','',
        '## Próximas obligaciones antes de integrar','',
        '1. Vincular los orígenes del objeto y sus vidas a las entradas públicas e internas, y demostrar la no interferencia de las sombras de pila en todos los caminos admitidos.',
        '2. Resolver o acotar las entradas indirectas y los observadores de código/pila. Registrar expresamente los cambios de fronteras de instrucción aceptados por Performance.',
        '3. Validar #UD original frente a LOCK nativo en pruebas privadas de 86Box: permisos, COW, páginas de guarda, fallos, reanudación, concurrencia y depuración del código modificado.',
        '4. Medir el camino completo en Ring 3, con A/A y orden balanceado, antes de atribuir ahorro de ciclos. No importar las cifras CPL0 de los auxiliares XCHG.',
        '5. Integrar únicamente en una copia independiente cuando se cierren los contratos correspondientes; después, A/B de componentes y estabilidad Windows.','']
    (O/'RESULTADO-ES.md').write_text('\n'.join(lines),encoding='utf-8')
    files=[x for x in O.rglob('*') if x.is_file() and x.name not in ['bundle.zip','bundle-verification.json']]
    bundle=O/'bundle.zip'
    with zipfile.ZipFile(bundle,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for path in files:z.write(path,str(path.relative_to(O)).replace('\\','/'))
    with zipfile.ZipFile(bundle) as z:
        assert z.testzip() is None
        for path in files:assert hashlib.sha256(z.read(str(path.relative_to(O)).replace('\\','/'))).hexdigest()==sha(path)
    (O/'bundle-verification.json').write_text(json.dumps(dict(SHA256=sha(bundle),entries=len(files),all_entries_roundtrip_SHA256_match=True,includes_OS_images=False,existing_workspace_sources_required=True,production_promoted=False),indent=2))
    print('CRYPT_REPORT_SEALED',len(files),'entries',sha(bundle),'old component source retained',restored,flush=True)

if __name__=='__main__':main()
