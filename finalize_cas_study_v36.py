"""Write the evidence index and bilingual lab report; never install anything."""
import hashlib,html,json
from pathlib import Path
import direct_386_backend as d

R=d.R;O=R/'reports/compareexchange-v36'


def read(path):return json.loads(Path(path).read_text())
def digest(path):
    with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()


def main():
    O.mkdir(exist_ok=True)
    dispatch=read(R/'reports/iteration36-compareexchange-tests.json')
    lab=read(R/'cas-syscall-lab-v36/manifest.json');tests=read(R/'cas-syscall-lab-v36/tests.json')
    returned=read(R/'cas-syscall-lab-v36/syscall-return-tests.json')
    constants=read(R/'reports/fixed-cas-v36/review-with-relocations.json')
    zero=read(R/'reports/zero-cas-v36/review.json')
    assert dispatch['status']==tests['status']==returned['status']=='PASS'
    assert constants['new_sites_applied']==zero['new_sites_applied']==0
    assert lab['status']=='OFFLINE_TESTED_NOT_INSTALLED'
    limitations=lab['not_claimed']+[
        'The inherited user #UD dispatcher recognizes fixed preferred EIPs. A relocated KERNEL32 error fallback still inherits that limitation; relocated user tests compare the ABI against a native-x86 oracle, not a live 386 fault delivery.',
        'Public QSI dispatch state/prefix and actual private service return were tested; public OS query results were not exercised in a running NT kernel.',
        'The 27-byte #UD shortcut helps these two sites and adds five instructions to other user #UD dispatches; no whole-system speed claim.']
    lab['validation_limits']=limitations;lab['real_syscall_return_tests']=str(R/'cas-syscall-lab-v36/syscall-return-tests.json')
    (R/'cas-syscall-lab-v36/manifest.json').write_text(json.dumps(lab,indent=2)+'\n')
    hashes=[]
    scripts=['build_compareexchange_v36.py','test_compareexchange_v36.py','build_cas_syscall_lab_v36.py',
             'test_cas_syscall_lab_v36.py','test_cas_syscall_return_v36.py','audit_zero_cas_v36.py',
             'review_zero_cas_v36.py','audit_fixed_cas_v36.py','classify_fixed_cas_relocations_v36.py','finalize_cas_study_v36.py']
    for name in scripts:hashes.append(dict(path=str(R/name),sha256=digest(R/name)))
    parent=read(R/'reports/iteration35-iso.json');iso=Path(parent['iso'])
    assert digest(iso)==parent['sha256']
    assert not (R.parent/'Windows 2000 - 386 installer v36 experimental.iso').exists()
    scalar=constants['preexisting_local_constant_kinds'].get('local_scalar_constant',0)
    pointers=constants['preexisting_local_constant_kinds'].get('possibly_relocated_address',0)
    report=dict(status='LAB_AND_AUDITS_COMPLETE_NOT_INSTALLED',
        dispatch=dict(tests=dispatch['cases'],report=str(R/'reports/iteration36-compareexchange-tests.json'),kernels=dispatch['kernels']),
        private_syscall=dict(tests=tests['cases'],real_return_tests=returned['cases']+returned.get('additional_real_error_returns',0),
            manifest=str(R/'cas-syscall-lab-v36/manifest.json'),tests_report=str(R/'cas-syscall-lab-v36/tests.json'),return_tests=str(R/'cas-syscall-lab-v36/syscall-return-tests.json')),
        fixed_constants=dict(calls_reviewed=constants['calls_reviewed'],local_candidates=constants['fixed_constant_call_candidates'],
            backward_edge_candidates=constants['nearby_backward_edge_candidates'],preexisting_scalar_paths=scalar,preexisting_relocated_literal_paths=pointers,
            preexisting_scalar_histogram=constants['preexisting_fixed_scalar_histogram'],new_sites_applied=0,
            report=str(R/'reports/fixed-cas-v36/review-with-relocations.json'),offsets=str(R/'reports/fixed-cas-v36/offsets-reviewed.csv')),
        inherited_release_iso=dict(path=str(iso),sha256=parent['sha256'],unchanged=True),
        vm_modified=False,iso_generated=False,private_syscall_installed=False,live_benchmark_performed=False,
        source_script_hashes=hashes,limitations=limitations,
        next_step='Benchmark #UD baseline, prioritized #UD and the private syscall in an isolated preserved 386 VM copy, including real paging/COW/error delivery; retain 486 native route. Do not activate solely from instruction counts.')
    (O/'report.json').write_text(json.dumps(report,indent=2)+'\n')
    h=html.escape
    rows=''.join(f'<tr><td>{h(k["name"])}</td><td><code>{site}</code></td><td>{v["parent_instructions"]}</td><td>{v["new_instructions"]}</td></tr>' for k in dispatch['kernels'] for site,v in k['dispatch_counts'].items())
    constrows=''.join(f'<tr><td><code>{x["hex"]}</code></td><td>{x["sites"]}</td></tr>' for x in constants['preexisting_fixed_scalar_histogram'])
    offsets=''.join(f'<tr><td>{h(k["name"])}</td><td><code>0x{k["qsi_entry_rva"]:x}</code></td><td><code>0x{k["gate_rva"]:x}</code></td><td><code>0x{k["helper_rva"]:x}</code></td><td><code>{k["sha256"]}</code></td></tr>' for k in lab['kernels'])
    candidates=''.join(f'<tr><td>{h(x["module"])}</td><td><code>0x{x["rva"]:x}</code></td><td><code>{x["constant_hex"]}</code></td><td>{h(x["review"])}</td></tr>' for x in constants['candidates'] if x['retry_windows'])
    source_rows=''.join(f'<tr><td>{h(Path(x["path"]).name)}</td><td><code>{x["sha256"]}</code></td></tr>' for x in hashes)
    limits=''.join('<li>'+h(x)+'</li>' for x in limitations)
    text=f'''<!doctype html><html lang="es"><meta charset="utf-8"><title>InterlockedCompareExchange — Windows 2000 / 386 — v36 laboratory</title>
<style>body{{max-width:1150px;margin:36px auto;padding:0 24px;font:16px/1.55 system-ui;color:#202832}}table{{border-collapse:collapse;width:100%;font-size:14px;margin:20px 0}}td,th{{border:1px solid #cad1db;padding:8px;text-align:left;vertical-align:top}}code{{overflow-wrap:anywhere}}h1,h2{{line-height:1.25}}.notice{{padding:16px;background:#eef3fa;border-left:4px solid #345f9e}}</style>
<h1>InterlockedCompareExchange: investigación de Windows 2000 para el 386</h1>
<p class="notice">Laboratorio offline. La VM y la ISO v35 permanecen intactas. No se ha creado una ISO v36 ni activado el protocolo privado. Los resultados no son una medición de velocidad en un 386 real o emulado.</p>
<h2>1. Despacho de #UD</h2><p>Se añadieron 27 bytes a cada copia de kernel y se redirigió un salto después de las guardas existentes de familia/UP/Ring 3. Las direcciones exactas KERNEL32 0x7C57B608 y 0x7C57B609 van a sus manejadores originales. No se cambió su operación, comprobación de bytes, memoria, COW, registros, flags o escritura en comparación fallida.</p>
<p>Pasaron {dispatch['cases']} comprobaciones de rutas y ejecución contra instrucciones x86 nativas. El ahorro siguiente corresponde solo al despacho, no a la función completa. Otras excepciones de usuario añaden cinco instrucciones.</p>
<table><tr><th>Kernel</th><th>EIP</th><th>Despacho anterior</th><th>Despacho nuevo</th></tr>{rows}</table>
<h2>2. Protocolo privado sobre NtQuerySystemInformation</h2><p>Clase privada 0x386CA500. EAX devuelve el valor anterior completo con CF=0; CF=1 distingue un error, incluso cuando un dato válido tiene el mismo patrón 0xC0000005. El selector de proceso activa el envoltorio únicamente para familia 3/UP. El kernel valida el hilo, marco, modo usuario, retorno de la syscall, CPU y memoria ordinaria. CLI se usa dentro del kernel; no en Ring 3. Tras resolver una página se revalidan ambas páginas y permisos. Se conserva una escritura del operando también cuando no coincide la comparación.</p>
<p>Adaptaciones verificadas respecto a NT 4: PreviousMode del hilo es +0x134, no +0x137; TrapFrame es +0x128. NTDLL usa servicio 0x97, stub 0x77F889DC y retorno 0x77F889E7. MmAccessFault recibe (Store=1, VA, UserMode=1, TrapFrame). Un error restaura el contexto de entrada y vuelve al CMPXCHG original, en lugar de convertir todos los errores en RtlRaiseStatus.</p>
<p>Pasaron {tests['cases']} pruebas del helper, guardas, selector y ABI CPL3, más {report['private_syscall']['real_return_tests']} ejecuciones del recorrido real del despachador/copia de argumentos/IRETD/RET16. El marco de entrada de la interrupción y las tablas de arranque son fixtures; las instrucciones de ese recorrido son los bytes reales del PE. La paginación y MmAccessFault siguen modelados; falta validarlos en una VM de laboratorio y medir tiempos frente a #UD.</p>
<table><tr><th>Kernel de laboratorio</th><th>NtQSI RVA</th><th>Guarda RVA</th><th>Helper RVA</th><th>SHA256</th></tr>{offsets}</table>
<h2>3. Bucles que escriben constantes</h2><p>Se revalidaron los hashes y bytes de 399 llamadas importadas (189 de usuario y 210 de kernel), en 99 imágenes fuente, y los 273 análisis previos de ventanas inline. La propagación local encontró {constants['fixed_constant_call_candidates']} candidatos con un valor constante visible; diez tienen saltos de vuelta cercanos. Eso no demuestra que escriban incondicionalmente el mismo valor.</p>
<p>De los 103 bucles incondicionales del kernel ya transformados en v34 y conservados en v35, {scalar} tienen preparación de una constante escalar visible y {pointers} una dirección/literal reubicable coincidente. XCHG ya admite el valor arbitrario que recibe EDX; esas direcciones no se tratan como números fijos al cambiar la base.</p>
<table><tr><th>Constante escalar en rutas ya optimizadas</th><th>Sitios</th></tr>{constrows}</table>
<p>Se ejecutaron contraejemplos con los bytes reales: MSAFD preserva un estado distinto de 1, MSWSOCK preserva una entrada que otro hilo reemplaza después de comprobar su identidad, y ACPI conserva el estado 2 cuando intenta solo 3 → 4. Un XCHG ciego los modifica. En ESENT, escribir cero en un WORD bajo y 0xFFFF en el alto construye 0xFFFF0000, no cero. No se aplicó ninguna sustitución nueva de estas llamadas.</p>
<table><tr><th>Módulo</th><th>RVA</th><th>Constante local</th><th>Revisión del salto de vuelta</th></tr>{candidates}</table>
<h2>English evidence summary</h2><p>The #UD prioritization preserves the existing handlers and passed {dispatch['cases']} offline checks. The separate private-QSI prototype passed {tests['cases']} helper/gate/selector/CPL3 tests and {report['private_syscall']['real_return_tests']} executions of the real Windows 2000 service dispatch and return instructions with a hardware-frame fixture. Neither result proves a speedup. The active VM and v35 ISO are unchanged.</p>
<p>The constant search covered 399 known imported CAS calls and 273 previously reviewed inline windows, with exact source hashes/bytes revalidated. There are {constants['fixed_constant_call_candidates']} locally constant candidates and ten nearby backward-edge cases. {scalar} already-optimized unconditional kernel exchange paths have visible scalar setup; {pointers} further paths use possibly relocated addresses. Conditional state transitions, bucket revalidation, wait loops and partial-word constructions are not blindly rewritten. No new constant-CAS patch was applied.</p>
<h2>Limits / límites</h2><ul>{limits}</ul><p>The discovery pass can miss distant or merged definitions, explicit stack-slot arguments and dynamically resolved calls. A local constant is not an all-path invariant. The next step is an isolated, preserved 386 VM benchmark and real paging/error validation; no VM was opened or controlled by this study.</p>
<h2>Reproducibilidad y archivos</h2><p>En una copia limpia del proyecto con las salidas nuevas ausentes: build_compareexchange_v36.py → test_compareexchange_v36.py; build_cas_syscall_lab_v36.py → test_cas_syscall_lab_v36.py → test_cas_syscall_return_v36.py → <code>python -c "import test_cas_syscall_return_v36 as s; s.errors()"</code>; audit_zero_cas_v36.py → review_zero_cas_v36.py → audit_fixed_cas_v36.py → classify_fixed_cas_relocations_v36.py → finalize_cas_study_v36.py. Los constructores evitan sobrescribir iteraciones existentes. El constructor de ISO preparado no se ejecutó.</p>
<p>Índice: <a href="report.json">report.json</a>. Catálogo: <a href="../fixed-cas-v36/offsets-reviewed.csv">offsets-reviewed.csv</a>. Revisión completa: <a href="../fixed-cas-v36/review-with-relocations.json">review-with-relocations.json</a>.</p>
<p>ISO v35 conservada: <code>{h(str(iso))}</code><br>SHA256: <code>{parent['sha256']}</code>.</p>
<table><tr><th>Fuente</th><th>SHA256</th></tr>{source_rows}</table></html>'''
    (O/'informe.html').write_text(text,encoding='utf-8')
    print(json.dumps(dict(report=str(O/'informe.html'),dispatch_tests=dispatch['cases'],syscall_tests=tests['cases'],real_return_tests=report['private_syscall']['real_return_tests'],preexisting_scalar_paths=scalar,preexisting_relocated_literal_paths=pointers,release_iso_unchanged=True),indent=2),flush=True)


if __name__=='__main__':main()
