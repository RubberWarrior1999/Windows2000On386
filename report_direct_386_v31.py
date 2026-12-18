"""Bind final outputs, coverage, test evidence and bilingual implementation notes."""
import json,csv,hashlib,html,collections,shutil
from pathlib import Path
import direct_386_backend as d
R=d.R;O=R/'installer-v31';P=R/'reports'
def load(path):return json.loads(Path(path).read_text())
def regression():
    core=load(P/'iteration31-shim-tests.json');assert len(core)==2 and all(x['passed'] for x in core)
    components=[];count=sum(x['cases'] for x in core)
    for name in ('iteration31-indirect-native-trap-tests.json','iteration31-native-alias-tests.json','iteration31-compatible-image-tests.json','iteration31-copied-mmx-tests.json'):
        value=load(P/name);assert value['status']=='PASS';count+=value['cases'];components.append(dict(path=str(P/name),cases=value['cases']))
    user=load(P/'iteration30-user-bswap-tests.json');assert user['status']=='PASS' and d.sha((O/'ntdll.dll').read_bytes())==user['sha256']
    engine=load(P/'iteration29-block-engine-tests.json');assert engine['status']=='PASS'
    count+=user['cases']+engine['cases'];components += [dict(path=str(P/'iteration30-user-bswap-tests.json'),cases=user['cases'],exact_binary_reuse=True),dict(path=str(P/'iteration29-block-engine-tests.json'),cases=engine['cases'])]
    kernels=[]
    for name in ('ntoskrnl.exe','ntkrnlmp.exe'):
        raw=(O/name).read_bytes();m=load(O/(name+'.manifest.json'));assert d.sha(raw)==m['output_sha256'];kernels.append(dict(name=name,sha256=d.sha(raw)))
    result=dict(status='PASS',cases=count,core=core,components=components,kernels=kernels,live_boot_tested=False,
                limits='Unicorn instruction execution and modeled page tables/syscalls; neither a fresh Windows installation nor a physical 386 has been validated')
    (P/'iteration31-regression-tests.json').write_text(json.dumps(result,indent=2)+'\n');print('REGRESSION',count,'PASS',flush=True)
    return result
def main():
    reg=regression();direct=load(P/'iteration31-advanced-tests.json');assert direct['status']=='PASS'
    assert {Path(x['path']).name for x in direct['modules']}>={'ntoskrnl.exe','ntkrnlmp.exe'}
    for row in direct['modules']:assert d.sha(Path(row['path']).read_bytes())==row['sha256']
    drivers=load(O/'direct-drivers.json');modules=[];records=[];pending=[]
    manifest=load(R/'installer-v19/ntoskrnl.exe.manifest.json');driver_items=collections.defaultdict(dict)
    for x in manifest['items']:
        if x.get('domain')=='driver':driver_items[x['module']['sha256']][x['rva']]=x
    work=[]
    for row in drivers['modules']:
        if row.get('path'):work.append((row['module'],row['original_sha256'],row['sha256'],row['selected'],driver_items[row['original_sha256']],row.get('operations_pending',[])))
    for name in ('ntoskrnl.exe','ntkrnlmp.exe'):
        m=load(O/(name+'.manifest.json'));backend=m['direct_privileged_backend'];items={x['rva']:x for x in m['items'] if x.get('domain','kernel')=='kernel'}
        work.append((name,m['config']['sha'],m['output_sha256'],backend['selected'],items,backend['excluded']))
    for name,original,current,plans,items,excluded in work:
        covered={at for plan in plans for at in plan.get('optimized_instruction_rvas',[plan['rva']])}
        applicable={at:x for at,x in items.items() if x['op'] in ('bswap','xadd','cmpxchg')}
        counts=collections.Counter(x['op'] for at,x in applicable.items() if at in covered)
        modules.append(dict(module=name,source_sha256=original,output_sha256=current,validated_sites=len(applicable),direct_sites=sum(counts.values()),direct_operations=dict(counts),unconverted=[dict(rva=at,op=x['op']) for at,x in applicable.items() if at not in covered]))
        for x in excluded:pending.append(dict(module=name,rva=x['rva'],op=x['op'],reason=x.get('reason'),details=x.get('details',{})))
        for plan in plans:
            for at in plan.get('optimized_instruction_rvas',[plan['rva']]):
                if at not in items:continue
                x=items[at];records.append(dict(module=name,source_sha256=original,output_sha256=current,operation=x['op'],instruction_rva=hex(at),original_bytes=x['bytes'],
                    detour_rva=hex(plan['rva']),detour_size=plan.get('patch_size',plan['window_size']),helper_rva=hex(plan['thunk_rva']),
                    implementation=plan.get('op'),proof=plan.get('proof',{}).get('kind','Proved dead result' if plan.get('native_add_dead_result') else ''),relocations=';'.join(hex(r) for r in plan.get('relocations',[])),cpu='Family 3 / uniprocessor; native original on family >= 4'))
    user=load(O/'user-bswap.json');user_original=d.pefile.PE(str(R/'expanded/ntdll.dll'))
    for plan in user['selected']:
        for at in plan['optimized_instruction_rvas']:
            records.append(dict(module='ntdll.dll',source_sha256=user['original_sha256'],output_sha256=user['sha256'],operation='bswap',instruction_rva=hex(at),original_bytes=user_original.get_data(at,2).hex(),
                detour_rva=hex(plan['rva']),detour_size=plan['window_size'],helper_rva=hex(plan['thunk_rva']),implementation='Whole shared byte-swap routine',proof='Exact register ABI and flag-preserving pure function',relocations='',cpu='Once per process AC probe; 386 direct route, 486+ original native BSWAP'))
    out=P/'direct-386-v31';out.mkdir(exist_ok=True)
    with (out/'offsets.csv').open('w',newline='',encoding='utf-8-sig') as f:
        writer=csv.DictWriter(f,fieldnames=list(records[0]));writer.writeheader();writer.writerows(records)
    native=sum(x['applied'] for row in drivers['modules'] for x in row.get('native_add_audit',[]));assert native==27
    totals=collections.Counter()
    for m in modules:totals.update(m['direct_operations'])
    assert totals['bswap']==342
    loops=load(P/'cmpxchg-arithmetic-loop-audit.json');assert loops['review_status']=='PASS'
    evidence=dict(status='OFFLINE_TESTED_EXPERIMENTAL',iteration=31,modules=modules,direct_privileged_operations=dict(totals),
        native_add_proved_sites=native,user_bswap_sites=3,user_frequency_measured=False,
        remaining_exception_sites=pending,other_candidates_policy='790 exact preserved images reviewed; unvalidated opcode/data candidates not blindly modified',
        cmpxchg_loop_review=dict(path=str(P/'cmpxchg-arithmetic-loop-audit.json'),classes=loops['reviewed_classes'],new_bare_inc_dec_add_patches=0),
        direct_tests=direct['cases'],regression_tests=reg['cases'],total_cases=direct['cases']+reg['cases'],
        vm_modified=False,source_v26_preserved=True,live_boot_tested=False,
        selector='Windows detects CPU family once. Kernel boot and each driver load select family-3/uniprocessor detours once; hot helpers contain no CPUID/family check. Family >=4 retains original native instructions. Shared NTDLL uses one AC-bit probe per process.',
        cx8='Original Windows one-time CX8 selection and native no-CX8 routines retained; classic heap without hardware CX8',
        driver_manifest=str(O/'direct-drivers.json'),kernel_manifests=[str(O/(name+'.manifest.json')) for name in ('ntoskrnl.exe','ntkrnlmp.exe')],user_manifest=str(O/'user-bswap.json'),
        signature_policy='Original catalogs and original SFC retained; replacement copies in main setup and recovery cabinets must agree. No Microsoft signature is fabricated; fresh-install signature behavior remains untested')
    iso_path=P/'iteration31-iso.json'
    if iso_path.exists():evidence['iso']=load(iso_path)
    (out/'report.json').write_text(json.dumps(evidence,indent=2)+'\n')
    notes=f'''<!doctype html><meta charset="utf-8"><title>Direct 386 backend v31</title><style>body{{font:17px/1.6 system-ui;max-width:920px;margin:40px auto;padding:20px;color:#18202c}}table{{border-collapse:collapse}}td,th{{padding:6px 14px;border:1px solid #ccd}}code{{background:#eef;padding:2px 5px}}</style>
<h1>386: rutas directas / direct paths — v31</h1>
<p><b>Experimental; probado offline. El arranque y una instalación nueva aún no se han validado.</b></p>
<h2>Español</h2><p>Se sustituyeron directamente {totals['bswap']} sitios BSWAP validados entre los dos kernels y 43 variantes de drivers, además de tres BSWAP en las dos funciones compartidas RtlUlongByteSwap y RtlUlonglongByteSwap de NTDLL. La frecuencia real en modo usuario no se ha medido; otros códecs y DLL no recibieron cambios basados en una frecuencia supuesta.</p>
<p>En 27 XADD con resultado antiguo demostrablemente descartado se usa ADD o LOCK ADD. Los demás XADD/CMPXCHG validados usan expansiones directas que conservan resultados y flags, con las excepciones documentadas en report.json. Los originales siguen en el disco: al iniciar se seleccionan los desvíos hacia código 386. En familias 4 y superiores se conservan las instrucciones nativas. No hay CPUID ni comprobación de familia por operación en la ruta directa. Se conserva la selección nativa de CX8 de Windows.</p>
<p>Las guardas verifican bytes, identidad, checksum, tamaño y relocaciones. En un 386/uniprocesador, los accesos de memoria admitidos mantienen interrupciones desactivadas durante la actualización; los casos no admitidos restauran el código original y vuelven al manejador de excepción. Las ventanas no publican escrituras diferidas si una lectura posterior no puede admitirse. No se habilita MMX: seis instrucciones MMX copiadas conservan su fallo nativo y dirección original.</p>
<p>La revisión adicional de CAS encontró 23 candidatos, incluidos 11 incrementos condicionados, tres intercambios de punteros y dos actualizaciones módulo 10. Ninguno quedó aprobado para un INC/DEC/ADD incondicional. Una optimización futura del bucle completo debe conservar predicados, reintentos, locales, registros devueltos y flags.</p>
<p>Se verificaron {evidence['total_cases']} casos: todos los bloques emitidos y selectores, guardas de identidad, dos bases de carga, valores y flags, accesos rechazados, comparaciones fallidas, relocaciones y la entrada real #UD/IRETD. Las tablas de páginas y llamadas de protección son modelos explícitos. Las copias de recuperación deben llevar los mismos binarios; la ISO v26 y el disco de la VM permanecen intactos. Los catálogos y SFC originales se conservan; estas pruebas no demuestran aceptación de firmas en una instalación nueva.</p>
<h2>English</h2><p><b>Experimental, offline tested; live boot and a fresh installation remain unvalidated.</b> The two kernels and 43 exact driver variants contain direct 386 routes for all {totals['bswap']} validated privileged BSWAP sites. Two shared NTDLL routines cover three additional user-mode BSWAP instructions; runtime frequency has not been measured. Twenty-seven proven dead-result XADD sites use native ADD/LOCK ADD.</p>
<p>Windows CPU classification selects the privileged route at boot/module initialization, rather than per operation. Family 4+ keeps the original native instructions; the original Windows CX8 selection remains intact. Exact byte/image/relocation guards reject mismatches. Ordinary writable RAM and uniprocessor admission, preserved GPRs/flags, deferred writes and precise cold fallback protect memory semantics. Copied MMX remains unsupported on CPUs without MMX and retains its original native fault address.</p>
<p>The extra CAS audit found 23 candidates including 11 conditional increments, pointer exchanges, modulo-10 updates and scans. None was approved for an unconditional INC/DEC/ADD replacement. Whole-loop work must preserve predicates, retry observations, stack locals, return registers and exit flags. {evidence['total_cases']} tests passed, using instruction emulation and explicitly modeled memory/syscalls. This is not proof of complete compatibility, physical 386 behavior, signature acceptance or successful installation.</p>
<p><a href="offsets.csv">Offsets / instrucciones / hashes CSV</a> · <a href="report.json">Complete evidence / evidencia completa</a></p>'''
    (out/'notes.html').write_text(notes,encoding='utf8')
    sources=out/'sources';sources.mkdir(exist_ok=True)
    names=['build_kernel_386.py','direct_386_backend.py','rewrite_blocks_386.py','dead_xadd_analysis.py','pe_append_386.py','advanced_kernel_386.py','build_advanced_386_v29.py','finalize_direct_386_v31.py','user_bswap_386.py','build_direct_iso_v31.py','test_advanced_386.py','test_rewrite_blocks_386.py','test_user_bswap_386.py','test_native_alias_386.py','audit_xadd_system_386.py','audit_cmpxchg_loops_386.py','classify_cmpxchg_loops_386.py','test_kernel_386.py','test_direct_386_backend.py','test_user_trap_direct.py','test_indirect_native_trap.py','test_compatible_images_v31.py','verify_runtime_v31.py','report_direct_386_v31.py']
    hashes={}
    for name in names:shutil.copyfile(R/name,sources/name);hashes[name]=d.sha((sources/name).read_bytes())
    (out/'source-hashes.json').write_text(json.dumps(hashes,indent=2)+'\n');print(json.dumps({k:evidence[k] for k in ('direct_privileged_operations','native_add_proved_sites','total_cases','remaining_exception_sites')},indent=2),flush=True)
if __name__=='__main__':regression() if '--regression-only' in __import__('sys').argv else main()
