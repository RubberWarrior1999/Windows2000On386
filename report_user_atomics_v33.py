"""Publish exact user-native sites, review limits, tests and bilingual notes."""
import json,csv,shutil
from pathlib import Path
import direct_386_backend as d
R=d.R;O=R/'installer-v33';P=R/'reports';OUT=P/'user-native-v33'
def load(p):return json.loads(Path(p).read_text())
def main():
    build=load(O/'user-native-atomics.json');tests=load(P/'iteration33-user-native-tests.json');family=load(P/'iteration33-native-family-tests.json');fallback=load(P/'iteration33-user-fallback-tests.json')
    review=load(P/'native-atomic-opportunities/loop-review.json');audit=load(P/'native-atomic-opportunities/audit.json');iso=load(P/'iteration33-iso.json')
    assert all(x['status']=='PASS' for x in (tests,family,fallback,review,audit,iso))
    OUT.mkdir(exist_ok=True);rows=[]
    for mod in build['modules']:
        assert d.sha(Path(mod['path']).read_bytes())==mod['sha256']
        for plan in mod['selected']:
            rows.append(dict(module=mod['module'],source_sha256=mod['original_sha256'],output_sha256=mod['sha256'],rva=hex(plan['rva']),
                original_bytes=plan['window_bytes'],native_bytes=plan['replacement_bytes'],patch_word_rva=hex(plan['patch_rva']),
                kind='LOCK ADD' if plan['locked'] else 'ADD',proof=plan['proof']['kind'],
                kill_rvas=';'.join(hex(x) for x in plan['proof']['kill_rvas']),selector='386 / one processor at DLL entry; original XADD on family >=4'))
    assert len(rows)==90
    with (OUT/'offsets.csv').open('w',encoding='utf-8-sig',newline='') as f:w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
    new_cases=tests['cases']+family['cases']+fallback['cases']
    result=dict(status='OFFLINE_TESTED_EXPERIMENTAL',iteration=33,iso=iso,modules=build['modules'],user_native_add_sites=90,
        native_instruction_families_reviewed=review['native_families_reviewed'],cas_windows_reviewed=review['loop_candidates'],user_cas_windows=review['user_loops'],
        algebraic_candidates=review['potential_families'],approved_whole_cas_loop_replacements=0,
        native_counterexample=family['counterexample'],new_test_cases=new_cases,test_reports=[str(P/name) for name in ('iteration33-user-native-tests.json','iteration33-native-family-tests.json','iteration33-user-fallback-tests.json')],
        excluded_memory_kill_cases=build['rejected'],
        selector='Reuse the already detected CPU mode from the exact supplied NTDLL; check one processor in the PEB; select once before each original DLL entry; no per-operation CPU test',
        runtime='Native hardware ADD, with LOCK preserved. A default DS/SS prefix retains instruction length, operand/relocation offsets and faulting EIP. Original XADD remains on disk for native family 4+ selection.',
        privilege='No CLI/STI, CRx or kernel PTE access in user replacements/selectors. NtProtectVirtualMemory changes own code-page permissions only during DLL initialization.',
        remaining_user_handler_compatibility='Kernels are identical to v32; all original user instruction RVAs/bytes remain on disk. Remaining original sites retain their opcode guards; the affected exact sources had no PE header-size/checksum guards to weaken.',
        limitations='No live boot/fresh-install test. Startup protection calls modeled; native instructions, GDT/CPL3 and write-protection fault EIPs executed in the instruction emulator. Intermediate dead-register values can differ until their proved overwrite, as in ordinary optimization.',
        source_architecture_reference='https://cdrdv2-public.intel.com/774492/325383-sdm-vol-2abcd.pdf',vm_modified=False,kernel_binaries_changed=False)
    (OUT/'report.json').write_text(json.dumps(result,indent=2)+'\n')
    (OUT/'notes.html').write_text(f'''<!doctype html><meta charset="utf-8"><title>Operaciones nativas de usuario — v33</title><style>body{{font:17px/1.6 system-ui;max-width:940px;margin:40px auto;padding:20px}}code{{background:#eef;padding:2px 5px}}td,th{{border:1px solid #ccd;padding:6px 12px}}table{{border-collapse:collapse}}</style>
<h1>Operaciones atómicas nativas de usuario / Native user atomics — v33</h1>
<h2>Español</h2><p><b>Experimental, probado offline. Aún falta validar el arranque y una instalación nueva.</b></p>
<p>La revisión incluye LOCK INC, DEC, ADD, SUB, AND, OR, XOR, NOT, NEG, BTS, BTR, BTC y XCHG. Sus formas de memoria son operaciones nativas utilizables desde Ring 3; CLI/STI no son una opción general de Windows en ese nivel. Se ejecutaron pruebas en CPL3, incluidos CF para BTS/BTR/BTC, conservación de flags de NOT/XCHG y CF de INC/DEC/NEG.</p>
<p>Se añadieron <b>90 sustituciones directas XADD → ADD</b>: 88 en ESENT.DLL y dos en WINHTTP.DLL. El valor antiguo del registro queda sobrescrito en todos los caminos probados antes de cualquier acceso que pueda fallar. Se excluyeron dos casos adicionales cuya sobrescritura depende de una lectura de memoria: si esa lectura fallase, no podríamos garantizar el contexto de excepción anterior desde Ring 3.</p>
<p>La ruta conserva LOCK donde existía. Cambia solo una palabra del opcode: <code>0F C1</code> pasa a ADD con el prefijo del segmento DS/SS que ya era el predeterminado. Así se conservan tamaño, operandos, relocaciones y dirección de la instrucción que podría fallar. No se hace una lectura posterior del contador para reconstruir el valor antiguo ni se enmascaran interrupciones.</p>
<p>El selector se ejecuta antes de la entrada original de cada DLL. Reutiliza la clasificación del NTDLL exacto incluido y comprueba un procesador; no ejecuta CPUID por operación. En 386 activa los ADD nativos; en 486 y superiores deja los XADD originales. Se restauran las protecciones de las páginas. Un fallo de protección o una guarda de bytes que no coincide conserva la ruta anterior.</p>
<p>La búsqueda ampliada examinó {audit['images_verified']} imágenes con instrucciones candidatas y {review['loop_candidates']} ventanas de posible bucle CAS, {review['user_loops']} de usuario. El análisis simbólico distingue el valor propuesto de instrucciones de bits o sumas incidentales. Ningún bucle completo se sustituyó automáticamente: conservan condiciones, valores viejos devueltos, locales, efectos de reintento y flags que necesitan una demostración adicional.</p>
<p>Contraejemplo probado: NTDLL RVA <code>0x3387D</code> comprueba que una palabra sea distinta de cero antes de activar el bit 1. Si otro actor la vacía entre la comprobación y el CAS, el código original reintenta y deja cero. Un LOCK BTS incondicional escribiría 2 y daría éxito. El valor anterior del bit en CF no permite distinguir ese cero de otros valores con el bit apagado. NOT no modifica flags; NEG y las operaciones de bits tampoco reproducen automáticamente los flags de un CAS exitoso.</p>
<p>Pasaron {new_cases} pruebas nuevas: {tests['cases']} de selectores y sitios nativos, {family['cases']} de familias nativas/contraejemplo y {fallback['cases']} de las rutas de excepción que permanecen. Las instrucciones de los sitios se ejecutaron en CPL3 con fallos de escritura comparados en el EIP original. Las llamadas iniciales de protección se modelaron; esto no es un arranque completo de Windows.</p>
<p>La ISO v33 cambia únicamente las dos DLL y conserva los kernels, drivers, NTDLL, catálogos y SFC de v32. Se verificaron las copias presentes en los medios y todos los demás archivos de los espacios ISO/Joliet. Las versiones anteriores y la VM permanecen intactas. La política de firmas de la base se conserva; la instalación nueva aún no está validada.</p>
<h2>English</h2><p><b>Experimental; offline tested, with no live boot or fresh-install validation.</b> The review covers LOCK INC/DEC/ADD/SUB/AND/OR/XOR/NOT/NEG/BTS/BTR/BTC and memory XCHG. Their memory forms were exercised in CPL3 without CLI/STI.</p>
<p>Ninety proven dead-output XADD sites now have native user ADD routes: 88 ESENT and two WinHTTP sites. LOCK is preserved. A default DS/SS prefix retains length, operand/relocation offsets and the original fault EIP. Two memory-load-kill cases were excluded because a later fault could observe the old register value. The startup selector reuses the supplied NTDLL CPU mode, checks one processor and patches before the original DLL entry. Family 4+ retains original XADD. There is no hot-path CPU check or kernel-only instruction.</p>
<p>The merged review found {review['loop_candidates']} possible CAS windows, including {review['user_loops']} user windows. Algebraic candidates are not approved transformations: predicates, returned old values, stack writes, retry effects and exit flags remain observable. A tested NTDLL example shows that replacing a conditional CAS with BTS can turn a concurrently emptied null word into 2 and incorrectly report success. CF only returns one old bit.</p>
<p>{new_cases} new cases passed, including real CPL3 instruction execution, write-protection fault addresses and representative unchanged kernel exception paths. Startup protection syscalls were modeled. Kernels/drivers/NTDLL and the VM are unchanged; all non-target ISO/Joliet files were checked. Debug stepping may observe a different dead register before its proved overwrite. No complete-installation or signature-acceptance claim is made.</p>
<p><a href="offsets.csv">Offsets and hashes / offsets e instrucciones</a> · <a href="report.json">Full evidence / evidencia completa</a> · <a href="https://cdrdv2-public.intel.com/774492/325383-sdm-vol-2abcd.pdf">Intel instruction reference</a></p>''',encoding='utf8')
    source=OUT/'sources';source.mkdir(exist_ok=True)
    names=('audit_native_atomics_386.py','classify_native_atomic_loops_386.py','build_user_native_atomics_v33.py','test_user_native_atomics_v33.py','test_native_atomic_families_v33.py','verify_user_native_compat_v33.py','build_user_atomics_iso_v33.py','report_user_atomics_v33.py','pe_append_386.py','rewrite_blocks_386.py','dead_xadd_analysis.py')
    for name in names:shutil.copyfile(R/name,source/name)
    (OUT/'source-hashes.json').write_text(json.dumps({name:d.sha((source/name).read_bytes()) for name in names},indent=2)+'\n')
    print('USER NATIVE',len(rows),'TESTS',new_cases,'CAS windows',review['loop_candidates'],'ISO',iso['sha256'],flush=True)
if __name__=='__main__':main()
