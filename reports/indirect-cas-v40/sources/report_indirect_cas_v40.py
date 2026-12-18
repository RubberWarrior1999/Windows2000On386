"""Final bilingual per-site review, evidence, exclusions and v40 release manifest."""
import json,html,collections,hashlib,datetime,shutil,ast,csv
from pathlib import Path
import direct_386_backend as d
R=d.R;O=R/'reports/indirect-cas-v40'


def main():
    m=json.loads((R/'installer-v40/fltmgr-indirect.json').read_text())
    t=json.loads((O/'fltmgr-tests.json').read_text());a=json.loads((O/'analysis-and-constant-tests.json').read_text())
    c=json.loads((O/'conditional-counterexamples.json').read_text());s=json.loads((O/'semantics.json').read_text())
    targets=json.loads((O/'targets.json').read_text());iso=json.loads((R/'reports/iteration40-iso.json').read_text())
    assert t['status']==iso['status']=='PASS' and t['sha256']==m['sha256']==iso['driver_sha256']
    assert s['sites']==40 and targets['by_target_resolution']=={'single_CAS_import_in_recovered_CFG':40}
    assert iso['outside_i386_media_scan']['all_iso_paths_walked']
    assert d.sha(Path(m['path']).read_bytes())==m['sha256'] and d.sha(Path(iso['iso']).read_bytes())==iso['sha256']
    assert d.sha(Path(iso['source']).read_bytes())==iso['source_sha256']
    costs=[x for x in t['instruction_counts_are_not_386_cycle_benchmarks'] if x['runtime']]
    example=next(x for x in costs if x['kernel']=='ntoskrnl.exe' and x['seed']==0 and not x['race'])
    pending=[x for x in s['sites_reviewed'] if 'pending' in x['decision'] or x['decision']=='Zero-test opportunity; retain CAS']
    retained=[x for x in s['sites_reviewed'] if x not in pending and x['rva']!=0xfc70]
    assert len(pending)==7 and len(retained)==32
    summary=dict(iteration=40,status='FORTY_REVIEWED_ONE_NEW_SITE_OFFLINE_TESTED_ISO_VERIFIED',
        created_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),sites_reviewed=40,modules=15,
        recovered_normal_CFG_targets_resolved=40,target_resolution_assumptions=targets['sites_reviewed'][0]['assumptions'],
        providers=dict(kernel=18,user=22),new_applied_sites=1,applied=dict(module='fltmgr.sys',CAS_RVA=0xfc70,
            native='LOCK BTR bit 1',patch_RVA=m['plan']['patch_rva'],helper_RVA=m['plan']['helper_rva']),
        remaining_research_sites=7,retained_conditional_or_full_state_protocol_sites=32,
        prior_native_FLTMGR_sites_retained=12,new_guarded_BTR_cases=t['cases'],
        mrxsmb_semantic_only_prototype_cases=a['mrxsmb_full_register_normal_semantic_cases'],CFG_controls=a['CFG_negative_and_positive_controls'],
        additional_conditional_rejection_comparisons=c['comparisons'],mrxsmb_prototype_applied=False,
        basecsp_finding='0xA6CB stores a per-thread TIB+4 owner token to the same field used at 0xA780: a binary 0/1 invariant is false',
        iso=iso['iso'],iso_sha256=iso['sha256'],driver=m['path'],driver_sha256=m['sha256'],
        previous_iso_preserved=True,kernels_and_all_prior_user_optimizations_unchanged=True,
        live_boot_tested=False,vm_modified=False,new_iso_created=True,source_iso_modified=False,
        report=str(O/'informe.html'),matrix=str(O/'forty-sites.csv'),
        native_cost_example_instruction_counts_not_cycles=example,
        next_validation='Boot a preserved copy using v40 on a 386 and confirm load selector / resident module; not performed in this offline task',
        limits=m['limits']+['Target resolution covers recovered normal-entry CFGs with stable IAT and standard nonvolatile-register ABI, not arbitrary SEH entries',
            'Unicorn fixtures model page tables and loader imports, not the complete real 386 MMU or timing',
            'MRXSMB XCHG is semantic-only; its fault-safe instruction placement is not established'])
    (R/'reports/iteration40-summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    (O/'report.json').write_text(json.dumps(dict(summary=summary,semantics=s,driver_manifest=m,test_report=t,
        semantic_prototype_tests=a,conditional_rejection_tests=c,media_report=iso),indent=2)+'\n')
    scripts=['resolve_indirect_cas_v40.py','classify_indirect_cas_v40.py','build_indirect_fltmgr_v40.py','test_indirect_fltmgr_v40.py',
        'test_indirect_review_v40.py','test_indirect_counterexamples_v40.py','build_fltmgr_iso_v40.py','verify_fltmgr_media_v40.py','report_indirect_cas_v40.py']
    out=O/'sources';out.mkdir(exist_ok=True);seen={};todo=list(scripts)
    while todo:
        name=todo.pop();path=R/name
        if name in seen or not path.exists():continue
        raw=path.read_bytes();seen[name]=dict(path=str(path),sha256=d.sha(raw))
        for node in ast.walk(ast.parse(raw.decode('utf-8-sig'))):
            mods=[x.name for x in node.names] if isinstance(node,ast.Import) else ([node.module] if isinstance(node,ast.ImportFrom) and node.module else [])
            for mod in mods:
                other=mod.split('.')[0]+'.py'
                if (R/other).exists():todo.append(other)
    for name in scripts:shutil.copyfile(R/name,out/name)
    (O/'reproduction.json').write_text(json.dumps(dict(working_directory=str(R),order=scripts,local_dependency_sources=seen,
        new_sources_copied=str(out),inputs=[str(R/'reports/cas-expanded-v39/review.json'),str(R/'reports/cas-expanded-v39/discovery.json'),
            str(R/'installer-v39/fltmgr-native.json'),str(R/'reports/iteration39-iso.json')],
        guard='Reproduce builds in a separate workspace with exact source inputs. Release builders refuse existing output directories/ISO; do not delete preserved v39.',
        intermediate_lab_payload=str(O/'lab-before-physical-guard'),
        note='The initial lab payload was superseded before release by an additional physical stack-alias guard; final tests/media use only the final SHA256.'),indent=2)+'\n')
    e=lambda value:html.escape(str(value))
    rows=''
    for x in s['sites_reviewed']:
        if x['module']=='fltmgr.sys' and x['rva']==0xfc70:decision='APPLIED — guarded BTR / aplicado con guardias'
        elif x in pending:decision='RESEARCH — pending obligations / investigación pendiente'
        else:decision='RETAIN CAS — conditional/full state / conservar protocolo'
        rows+='<tr>'+''.join(f'<td>{e(v)}</td>' for v in (x['module'],hex(x['rva']),hex(x['root_rva']),x['kind'],x['desired_expression'],x['path_predicate'],decision,'; '.join(x['remaining_obligations'])))+'</tr>'
    categories=''.join(f'<li>{e(k)}: {v}</li>' for k,v in t['by_category'].items())
    pendingrows=''.join('<tr>'+''.join(f'<td>{e(v)}</td>' for v in (x['module'],hex(x['rva']),x['decision'],'; '.join(x['remaining_obligations'])))+'</tr>' for x in pending)
    text=f'''<!doctype html><meta charset="utf-8"><title>Windows 2000 v40 — Review of 40 indirect CAS sites</title>
<style>body{{font:16px/1.55 system-ui;max-width:1400px;margin:32px auto;padding:0 20px;color:#182538}}h1,h2{{line-height:1.2}}table{{border-collapse:collapse;width:100%;font-size:13px}}td,th{{border:1px solid #ccd6df;padding:7px;vertical-align:top;text-align:left}}code{{overflow-wrap:anywhere}}.note{{padding:14px;background:#edf5fb;border-left:4px solid #3579a8}}.scroll{{overflow:auto}}li{{margin:5px 0}}</style>
<h1>Los 40 candidatos indirectos: revisión individual<br>The 40 indirect candidates: individual review</h1>
<p class="note"><b>Resultado / Outcome:</b> 40 sitios en 15 imágenes examinados; un destino CAS único en cada CFG normal recuperado. Una sustitución nueva aplicada en FLTMGR; siete sitios con obligaciones pendientes y 32 conservados por sus condiciones/protocolos completos. / Forty sites in 15 images reviewed; one CAS target in every recovered normal CFG. One new guarded FLTMGR substitution applied; seven research sites and 32 retained conditional/full-state protocols.</p>
<h2>Resolución de destinos / Target resolution</h2>
<p>Se reemplazó la propagación hacia atrás del descubrimiento por decodificación recursiva desde entradas de función y un punto fijo hacia delante. Así las cadenas/datos de secciones ejecutables no crean predecesores ficticios. Se conservaron todas las instrucciones, aristas, cargas IAT y hashes en <code>targets.json</code>. Los 40 sitios resuelven al import CAS: 18 NTOSKRNL y 22 KERNEL32. Esto asume entrada normal, IAT estable y preservación ABI de registros no volátiles; no prueba entradas SEH arbitrarias ni destinos modificados en ejecución. / Recursive rooted decoding plus forward fixed point resolves the 40 normal CFG targets, with explicit ABI/stable-IAT assumptions.</p>
<p>Estos sitios eran candidatos de optimización, no evidencia de 40 fallos nuevos. Las 18 llamadas del kernel ya se benefician del backend CAS compartido seleccionado al arrancar en el 386. / These are optimization candidates, not 40 newly failing instructions; the kernel calls already use the shared boot-selected backend.</p>
<h2>Aplicado: FLTMGR 0xFC70 / Applied change</h2>
<p>El bucle limpia el bit 1 y conserva la comparación en <code>[EBP+8]</code>. La ruta nativa toma el DWORD anterior completo y escribe ese comparador antes de <code>LOCK BTR [EDI],1</code>, dentro de la sección crítica UP con interrupciones deshabilitadas. Conserva EAX, EDX, ECX, los demás registros, flags y el valor final de la pila. / The native path retains the complete old DWORD and comparator store, rather than deriving the old word from CF alone.</p>
<p>Admisión adicional: ESI vivo debe coincidir con el import CAS guardado; la variable de comparación debe estar alineada, por encima del comparando empujado, en la misma página ordinaria y escribible de pila. Se rechaza el alias físico del destino con esa página, incluso con otra dirección virtual. Si falla cualquier condición se ejecutan el STORE/CALL/CMP originales, en sus direcciones originales. Se preserva incluso el bucle no terminante que puede provocar el alias destino/comparador. / Additional live-target and stack/PFN admission preserves the original cold and alias behavior.</p>
<p>Se modifica al cargar únicamente el prefijo RVA <code>0xFC68</code>, bytes <code>83E2FD8BCF</code>; PUSH <code>0xFC67</code>, STORE <code>0xFC6D</code>, CALL ESI <code>0xFC70</code> y salida <code>0xFC77</code> se conservan. Helper RVA <code>{hex(m['plan']['helper_rva'])}</code>. Selección una vez para familia 3/UP y kernels exactos; 486+ y SMP conservan la ruta original. No hay CPUID por operación.</p>
<p>En el modelo del backend 386 actual, un caso sin carrera pasó de {example['original_instructions']} a {example['guarded_BTR_instructions']} instrucciones ejecutadas. Es un conteo de instrucciones de Unicorn, no un benchmark de ciclos ni una promesa de velocidad real. / Model instruction counts are not real 386 cycle measurements.</p>
<h2>Hallazgos que cambiaron la decisión / Findings that changed the decision</h2>
<p><b>BASECSP 0xA6CB / 0xA780:</b> no es un campo exclusivamente 0/1. <code>FS:[0x18]</code> y luego <code>[TIB+4]</code> suministran a EBX un token propietario; 0xA6CB intenta publicarlo en <code>0x415A7C</code>, y la ruta reconoce al mismo propietario. 0xA780 usa el mismo campo con valor 1. Un XCHG podría reemplazar a otro propietario. / The shared field holds a TIB-derived owner token as well as sentinel 1, disproving the binary-lock hypothesis.</p>
<p><b>MRXSMB 0x407D:</b> el bucle converge a <code>0xDDDDDDDD</code>. Un prototipo XCHG igualó registros completos, flags y memoria en {a['mrxsmb_full_register_normal_semantic_cases']} casos normales. Al salir, EAX y EBX deben ser la constante, no el primer valor anterior de XCHG. No aplicado: solo quedan cuatro bytes de instrucciones de registro después del PUSH original; el prototipo fuera de línea no conserva todavía sus contextos de fallo. / Constant-write semantic prototype passed; safe instruction placement remains unresolved.</p>
<p><b>ES/MSAFD/FLTMGR:</b> los contadores tienen límites, campos empaquetados o estados con punteros etiquetados. Un INC/ADD/SUB aplicado sin reconstruir el protocolo puede saltarse el reexamen tras una carrera o evitar una ruta necesaria de espera/despertar. Se conservaron contraejemplos ejecutados para los reemplazos directos incorrectos. / Bounded/packed/tagged-state counters require their successful-snapshot and wake/wait protocols, not a blind arithmetic opcode swap.</p>
<h2>Siete sitios pendientes / Seven research sites</h2><div class="scroll"><table><tr><th>Module</th><th>RVA</th><th>Opportunity</th><th>Remaining obligations</th></tr>{pendingrows}</table></div>
<h2>Matriz completa / Complete 40-site matrix</h2><div class="scroll"><table><tr><th>Module</th><th>CAS RVA</th><th>Function root</th><th>Meaning</th><th>Desired value</th><th>Predicate</th><th>Decision</th><th>Evidence / obligations</th></tr>{rows}</table></div>
<h2>Pruebas / Tests</h2><ul>{categories}</ul>
<p><b>{t['cases']} pruebas</b> del PE final y sus rutas anteriores conservadas; {a['CFG_negative_and_positive_controls']} controles positivos/negativos del análisis; {a['mrxsmb_full_register_normal_semantic_cases']} comparaciones semánticas de MRXSMB sin aplicar; {c['comparisons']} comparaciones de contraejemplos en CPL3. / Final-PE tests, CFG controls, semantic-only prototype tests and executable rejection evidence are separate categories.</p>
<p>El guardia físico se añadió antes de la versión final; el primer binario de laboratorio quedó preservado en <code>lab-before-physical-guard</code>. El hash final de esta página y las pruebas coincide con el de la ISO. Las tablas de páginas/importaciones se modelan explícitamente; no sustituyen un arranque real ni prueban compatibilidad completa. / Final hashes correspond to the post-PFN-guard build; offline fixtures do not replace live boot validation.</p>
<h2>ISO y reproducción / Media and reproduction</h2>
<p><code>{e(iso['iso'])}</code><br>ISO SHA-256: <code>{iso['sha256']}</code><br>FLTMGR SHA-256: <code>{m['sha256']}</code></p>
<p>Solo cambia <code>/I386/FLTMGR.SY_</code>; extracción comprimida, archivos ISO/Joliet, arranque y otras 78 CAB verificados. Kernel, cambios previos de modo usuario y política de firmas conservados. v39 queda íntegra; no se inició ni modificó ninguna VM. / Only the exact FLTMGR payload changes; prior release, kernel/user changes, signature policy and VM state preserved.</p>
<p><code>forty-sites.csv</code>, <code>targets.json</code>, <code>semantics.json</code>, <code>fltmgr-tests.json</code>, <code>analysis-and-constant-tests.json</code>, <code>conditional-counterexamples.json</code> y <code>reproduction.json</code> conservan datos y hashes. Scripts nuevos en <code>sources/</code>; dependencias locales registradas por hash. Próxima validación: arrancar una copia preservada en 386 y confirmar el selector/módulo residente; esta tarea fue offline. / Evidence and new source scripts are preserved; live validation remains a separate step.</p>'''
    (O/'informe.html').write_text(text,encoding='utf-8')
    print('Final report',str(O/'informe.html'),'reviewed',40,'applied',1,'research',len(pending),'retained',len(retained),flush=True)


if __name__=='__main__':main()
