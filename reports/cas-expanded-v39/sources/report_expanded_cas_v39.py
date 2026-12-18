"""Bilingual evidence, exact offsets, conservative exclusions and source hashes."""
import json,csv,html,shutil,hashlib,datetime,ast,importlib.metadata
from pathlib import Path
import direct_386_backend as d

R=d.R;O=R/'reports/cas-expanded-v39'


def main():
    m=json.loads((R/'installer-v39/fltmgr-native.json').read_text())
    tests=json.loads((R/'reports/iteration39-fltmgr-native-tests.json').read_text())
    iso=json.loads((R/'reports/iteration39-iso.json').read_text())
    review=json.loads((O/'review.json').read_text());discovery=json.loads((O/'discovery.json').read_text())
    rejection=json.loads((O/'exclusion-counterexamples.json').read_text())
    assert tests['status']==iso['status']=='PASS' and tests['sha256']==iso['driver_sha256']==m['sha256']
    assert d.sha(Path(m['path']).read_bytes())==m['sha256']
    assert d.sha(Path(iso['iso']).read_bytes())==iso['sha256']
    assert d.sha(Path(iso['source']).read_bytes())==iso['source_sha256']
    assert iso['outside_i386_media_scan']['all_iso_paths_walked']
    prior=json.loads((R/'reports/bit-cas-v37/audit.json').read_text());unique={}
    applied={x['original_call_rva'] for x in m['plans'] if x['operation']!='or_register'}|{0x19551}
    for x in prior['candidates']:
        key=(x['sha256'],x['cas_rva'],x['analysis']['operation'],x['analysis']['bit'])
        if x['module']=='fltmgr.sys' and x['cas_rva'] in applied:continue
        if key not in unique:
            unique[key]=dict(module=x['module'],sha256=x['sha256'],cas_rva=x['cas_rva'],operation=x['analysis']['operation'],bit=x['analysis']['bit'],
                disposition='Not applied: full-word return/register state, additional faulting operations or path predicates require independent proof',
                symbolic_barriers=x['analysis']['barriers'],conditions=x['analysis']['conditions'])
    remaining=list(unique.values())
    with (O/'applied-sites.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.writer(f);w.writerow(['module','CAS_RVA','operation','bit_or_mask_register','loop_RVA','detour_RVA','detour_size','original_bytes','helper_RVA','success_RVA','original_CALL_relocation_RVA'])
        for p in m['plans']:w.writerow(['fltmgr.sys',hex(p['original_call_rva']),p['operation'],p['argument'],hex(p['loop_rva']),hex(p['patch_rva']),p['patch_size'],p['before'],hex(p['helper_rva']),hex(p['success_rva']),hex(p['original_call_rva']+2)])
    with (O/'unapplied-bit-sites.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.writer(f);w.writerow(['module','sha256','CAS_RVA','operation','bit','reason'])
        for p in remaining:w.writerow([p['module'],p['sha256'],hex(p['cas_rva']),p['operation'],p['bit'],p['disposition']])
    scripts=['discover_more_cas_v39.py','review_expanded_cas_v39.py','build_fltmgr_native_v39.py','test_fltmgr_native_v39.py',
        'build_fltmgr_iso_v39.py','verify_fltmgr_media_v39.py','test_cas_exclusions_v39.py','report_expanded_cas_v39.py']
    source_dir=O/'sources';source_dir.mkdir(exist_ok=True)
    seen={};queue=list(scripts)
    while queue:
        name=queue.pop()
        if name in seen:continue
        path=R/name
        if not path.exists():continue
        binary=path.read_bytes();seen[name]=dict(path=str(path),sha256=d.sha(binary))
        tree=ast.parse(binary.decode('utf-8-sig'))
        for node in ast.walk(tree):
            names=[x.name for x in node.names] if isinstance(node,ast.Import) else ([node.module] if isinstance(node,ast.ImportFrom) and node.module else [])
            for mod in names:
                candidate=mod.split('.')[0]+'.py'
                if (R/candidate).exists():queue.append(candidate)
    for script in scripts:shutil.copyfile(R/script,source_dir/script)
    packages={}
    for name in ('capstone','unicorn','keystone-engine','pefile','pycdlib'):
        try:packages[name]=importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:packages[name]='not found'
    (O/'reproduction.json').write_text(json.dumps(dict(commands=[f'python {s}' for s in scripts],
        order=['discover_more_cas_v39.py','review_expanded_cas_v39.py','build_fltmgr_native_v39.py','test_fltmgr_native_v39.py',
               'test_cas_exclusions_v39.py','build_fltmgr_iso_v39.py','verify_fltmgr_media_v39.py','report_expanded_cas_v39.py'],
        guard='Build scripts refuse existing outputs. Reproduce in a separate checkout/work directory with exact preserved inputs; do not delete prior releases.',
        local_source_dependency_hashes=seen,packages=packages,working_directory=str(R),
        source_images_inventory=str(R/'reports/interlocked-v34/audit.json'),
        new_source_files_copied=str(source_dir),dependency_sources_preserved_at_recorded_paths=True),indent=2)+'\n')
    summary=dict(iteration=39,status='OFFLINE_TESTED_ISO_VERIFIED_NOT_LIVE_BOOTED',created_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        new_applied_sites=len(m['plans']),by_operation={'LOCK BTS':7,'LOCK BTR':3,'LOCK OR register mask':1},
        retained_v38_BTS_sites=1,driver_sha256=m['sha256'],driver=str(m['path']),iso=iso['iso'],iso_sha256=iso['sha256'],
        new_driver_test_cases=tests['cases'],additional_rejection_test_cases=rejection['cases'],
        source_images_hash_checked=discovery['exact_images_checked'],additional_indirect_candidates=40,
        indirect_candidates_with_unknown_reaching_paths=31,bounded_indirect_candidates_without_observed_unknown_paths=9,
        newly_reviewed_extended_windows=review['new_extended_windows'],additional_algebraic_CAS_sites=review['additional_algebraic_site_count'],
        additional_algebraic_site=dict(module='fltmgr.sys',cas_rva=0xfc70,operation='LOCK BTR',bit=1,applied=False,
            reason='Stack-local comparand store and merged indirect-target paths still require exact fault/all-path proof'),
        rpcrt4_direct_callers_reviewed=9,prior_bit_candidates_still_unapplied=len(remaining),
        cpu_selection='Family 3 and one processor only; existing family-4+ and SMP instruction bodies remain original',
        hot_path='Native LOCK BTS/BTR/OR after conservative per-operand admission; no per-operation CPUID; original CAS retained on cold paths',
        guard_scope='Exact original loop bytes and HIGHLOW relocations, known kernel headers/SizeOfImage/checksum/timestamp/import addresses and exact CAS code variants',
        all_prior_kernel_and_user_changes_retained=True,prior_ISO_preserved=True,vm_modified=False,live_boot_tested=False,
        limitations=m['limits']+discovery['limits'],tests=str(R/'reports/iteration39-fltmgr-native-tests.json'),
        applied_manifest=str(R/'installer-v39/fltmgr-native.json'),discovery=str(O/'discovery.json'),review=str(O/'review.json'),
        report=str(O/'informe.html'))
    (R/'reports/iteration39-summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    (O/'report.json').write_text(json.dumps(dict(summary=summary,unapplied_prior_bit_sites=remaining,driver_manifest=m,
        test_report=tests,media_report=iso,exclusion_test_report=rejection),indent=2)+'\n')
    esc=lambda value:html.escape(str(value))
    rows=''.join('<tr>'+''.join(f'<td>{esc(v)}</td>' for v in (hex(p['original_call_rva']),p['operation'],p['argument'],hex(p['patch_rva']),p['before'],hex(p['helper_rva'])))+'</tr>' for p in m['plans'])
    stats=''.join(f'<li>{esc(k)}: {v}</li>' for k,v in tests['by_category'].items())
    new_rows=''.join(f'<tr><td>{esc(r["module"])}</td><td>{hex(r["rva"])}</td><td>{"unknown paths" if r["unresolved_reaching_paths_observed"] else "bounded target only"}</td></tr>' for r in review['additional_calls'])
    text=f'''<!doctype html><meta charset="utf-8"><title>Windows 2000 386 v39 — CAS audit / Auditoría CAS</title>
<style>body{{font:16px/1.5 system-ui;max-width:1120px;margin:36px auto;padding:0 20px;color:#152237}}h1,h2{{line-height:1.2}}table{{border-collapse:collapse;width:100%;font:13px/1.5 monospace}}td,th{{text-align:left;border:1px solid #ccd5df;padding:7px}}code{{overflow-wrap:anywhere}}.note{{background:#edf4fa;border-left:4px solid #3973ab;padding:14px}}li{{margin:5px 0}}</style>
<h1>v39: más rutas atómicas nativas del 386<br>Additional native 386 atomic paths</h1>
<p class="note"><b>Resultado / Outcome:</b> 11 sitios nuevos de FLTMGR aplicados; 8.892 pruebas offline aprobadas y 40 comparaciones adicionales que rechazan sustituciones incorrectas. ISO verificada, sin prueba de arranque real ni modificaciones de la VM. / 11 additional FLTMGR sites applied; 8,892 offline tests passed plus 40 rejection comparisons. Media verified; no live boot and no VM changes.</p>
<h2>Qué se aplicó / Applied changes</h2>
<p>7 LOCK BTS, 3 LOCK BTR y 1 LOCK OR con máscara variable en EDI. Se conserva el sitio BTS de v38. El selector actúa una vez al cargar FLTMGR, únicamente en familia 3/uniprocesador y con los kernels exactos conocidos. En familia 4+ o SMP se conserva la ruta original. No se consulta CPUID en cada operación. / Seven BTS, three BTR and one register-mask OR, retaining v38's existing BTS site. One-time module-load selection is restricted to known family-3/UP kernels; family 4+ and SMP retain original code.</p>
<p>Los helpers conservan el DWORD anterior completo, EDX, los demás registros y los flags definidos del CMP exitoso. Interrupciones deshabilitadas durante la instantánea y la operación; no se reconstruye el valor anterior con una lectura posterior. La ruta rápida exige RAM ordinaria residente, alineada, supervisor y escribible dentro del rango físico conservador. Si no se admite el operando, se reproducen únicamente instrucciones de registro y se vuelve al PUSH/CALL/CAS original con sus direcciones y relocaciones intactas. / Helpers retain the complete old DWORD, EDX, other GPRs and successful-CMP flags. Admission failures replay only nonfaulting register instructions and rejoin the original faulting code.</p>
<table><tr><th>CAS RVA</th><th>Native operation</th><th>Bit / mask</th><th>Detour RVA</th><th>Original bytes</th><th>Helper RVA</th></tr>{rows}</table>
<p>Offsets RVA; <code>installer-v39/fltmgr-native.json</code> contiene bytes completos, ensamblado de helpers, guardias, direcciones de salida y kernels aceptados. El binario de origen exacto es v38; la guarda que excluye el propio driver se amplió también en su helper conservado. / RVAs are image-relative; the manifest includes full helper code, guards, exit addresses and kernel identities. The retained v38 helper's self-image exclusion covers the enlarged driver.</p>
<h2>Búsqueda adicional / Expanded discovery</h2>
<p>Se verificaron los hashes de 632 entradas del inventario. La búsqueda de importaciones conservadas en registros, pequeños saltos intermediarios, bucles de hasta 4 KiB y referencias a resolución dinámica identificó 40 posibles sitios adicionales: 31 tienen rutas desconocidas y nueve solo una resolución acotada sin rutas desconocidas observadas. Ninguna de esas cifras constituye prueba de equivalencia. Se revisaron 164 ventanas de bucle adicionales; seis variantes mostraron una relación algebraica de bit, pero solo una dirección CAS era nueva respecto del inventario de bucles anterior. / 632 inventory entries hash-checked; 40 additional indirect candidates, comprising 31 with unknown paths and nine bounded single-target discoveries. 164 additional loop windows reviewed; six algebraic bit windows represent only one additional CAS address.</p>
<p><b>Nuevo candidato pendiente: FLTMGR CAS RVA 0xFC70, LOCK BTR bit 1.</b> Conserva <code>MOV [EBP+8],EAX</code> dentro del bucle y su comparador en memoria; moverlo puede cambiar el contexto de una excepción. La propagación genérica del puntero importado también encontró rutas mezcladas. No aplicado. / New pending candidate: FLTMGR 0xFC70, BTR bit 1. A faulting stack-local store and memory comparator require a separate proof, as do merged imported-target paths.</p>
<p>RPCRT4: se inspeccionaron nueve llamadores de 0xD0E1, 0x15FCA y 0x19733. Cuatro muestran EAX sobrescrito en todas las rutas normales acotadas examinadas, pero eso no demuestra que EDX/ECX o un contexto de fallo sean irrelevantes. Se conservan los helpers que devuelven el DWORD completo. / Nine RPCRT4 callers examined. Four have bounded normal-path EAX kills; this does not discharge EDX/ECX or fault-state obligations.</p>
<p>Las transiciones condicionales sin reintento —por ejemplo, CAS de 1 a 0 en SRV— no se convierten en BTR ni XCHG: si la palabra vale 3, CAS la deja en 3 y BTR la cambiaría a 2. Se ejecutaron 40 comparaciones en CPL3 para conservar contraejemplos. Quedan {len(remaining)} candidatos de bit del inventario anterior sin aplicar, además de los candidatos nuevos. / Conditional non-retrying CAS transitions are not unconditional RMW operations; concrete CPL3 counterexamples are preserved. {len(remaining)} prior bit candidates remain unapplied.</p>
<table><tr><th>Module</th><th>Additional indirect RVA</th><th>Discovery status — not patch approval</th></tr>{new_rows}</table>
<h2>Validación / Validation</h2><ul>{stats}</ul>
<p>Pruebas diferenciales del PE final con dos kernels exactos, bases relocadas, flags/registros completos, carreras anteriores al tramo crítico, CAS nativo y backend seleccionado al arrancar, rechazos de páginas/alias y contextos de fallo originales. Las tablas de páginas/importaciones son fixtures explícitos de Unicorn: estas pruebas no reproducen todo el MMU ni el cargador de un 386 real. Tampoco constituyen una medición de ciclos. / Final-PE differential tests model page tables and loader imports explicitly; they do not replace real 386 boot/MMU validation or cycle measurements.</p>
<h2>ISO y hashes / Media and hashes</h2>
<p><code>{esc(iso['iso'])}</code><br>SHA-256: <code>{iso['sha256']}</code><br>FLTMGR SHA-256: <code>{m['sha256']}</code></p>
<p>Solo cambia <code>/I386/FLTMGR.SY_</code>. Se comprobó su extracción, todos los archivos ISO/Joliet, imagen de arranque, kernels, cambios previos en modo usuario y las otras 78 CAB fuera de I386. v38 conservada íntegra. No se cambió la política de firmas. / Only I386/FLTMGR.SY_ changed; compressed extraction, all other ISO/Joliet files, boot image and 78 additional cabinets verified. v38 preserved; signature policy unchanged.</p>
<h2>Reproducción y límites / Reproduction and limits</h2>
<p><code>applied-sites.csv</code>, <code>unapplied-bit-sites.csv</code>, <code>discovery.json</code>, <code>review.json</code>, <code>exclusion-counterexamples.json</code>, <code>report.json</code> y <code>reproduction.json</code> conservan sitios, exclusiones, contexto y hashes del código fuente. Los nuevos scripts están en <code>sources/</code>. / Evidence, exclusions, source hashes and new scripts are preserved alongside this report.</p>
<p>La búsqueda estática sigue siendo acotada: datos mezclados con código, destinos calculados, rutas dinámicas y llamadas no identificadas impiden afirmar que todas las oportunidades estén agotadas. Se excluyen observación por depurador/paso a paso, escritores NMI/DMA y tablas de páginas o pila del kernel corruptas. La siguiente validación es arrancar una copia preservada con v39; aquí no se inició ni modificó ninguna VM. / Static recovery is bounded; this is not exhaustive runtime coverage. Debug/single-step transparency, NMI/DMA writers and corrupt MM/stack state are outside the admitted model. Next validation is a preserved-copy live boot; none was performed here.</p>'''
    (O/'informe.html').write_text(text,encoding='utf-8')
    print('Report',str(O/'informe.html'),'remaining prior bit candidates',len(remaining),'local source dependencies',len(seen),flush=True)


if __name__=='__main__':main()
