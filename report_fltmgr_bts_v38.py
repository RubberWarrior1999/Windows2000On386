"""Bilingual implementation/fault-context evidence for the protected BTS path."""
import json,html
from pathlib import Path
import direct_386_backend as d

R=d.R;O=R/'reports/fltmgr-bts-v38'


def read(path):return json.loads(Path(path).read_text())


def main():
    O.mkdir(exist_ok=True)
    m=read(R/'installer-v38/fltmgr-bts.json');a=read(R/'reports/iteration38-fltmgr-bts-tests.json')
    b=read(R/'reports/iteration38-fltmgr-bts-extended-tests.json');iso=read(R/'reports/iteration38-iso.json')
    assert a['status']==b['status']==iso['status']=='PASS'
    assert a['sha256']==b['sha256']==m['sha256']==iso['driver_sha256']
    assert d.sha(Path(m['path']).read_bytes())==m['sha256']
    assert iso['outside_i386_media_scan']['all_iso_paths_walked']
    scripts=['build_fltmgr_bts_v38.py','test_fltmgr_bts_v38.py','test_fltmgr_bts_extended_v38.py',
             'build_fltmgr_iso_v38.py','verify_fltmgr_media_v38.py','report_fltmgr_bts_v38.py']
    hashes=[dict(path=str(R/name),sha256=d.sha((R/name).read_bytes())) for name in scripts]
    total=a['cases']+b['cases']
    report=dict(status='BUILT_PACKAGED_OFFLINE_TESTED',iteration=38,tests=total,driver=m,
        primary_tests=str(R/'reports/iteration38-fltmgr-bts-tests.json'),extended_tests=str(R/'reports/iteration38-fltmgr-bts-extended-tests.json'),
        iso=iso,source_scripts=hashes,EDX_full_DWORD_preserved=True,
        original_operand_read_PUSH_CALL_CAS_and_return_addresses_preserved=True,
        exact_modeled_operand_and_PUSH_fault_contexts_verified=True,
        no_post_update_reread=True,no_faulting_instruction_relocated=True,vm_modified=False,live_boot_tested=False,
        scoped_assumptions=m['warm_policy'],limitations=m['limits'])
    (O/'report.json').write_text(json.dumps(report,indent=2)+'\n')
    h=html.escape
    rows=''.join(f'<tr><td>{h(k)}</td><td>{v}</td></tr>' for k,v in {**a['by_category'],**b['by_category']}.items())
    faults=''.join(f'<tr><td>{h(x["kernel"])}</td><td>{h(x["case"])}</td><td><code>0x{x["original"][0]["eip"]:08x}</code></td><td>{x["original"]==x["guarded_bts"]}</td></tr>' for x in a['fault_examples'])
    costs=''.join(f'<tr><td>{h(x["kernel"])}</td><td>{x["race"]}</td><td>{x["current_runtime_helper"]}</td><td>{x["guarded_bts"]}</td></tr>' for x in b['current_runtime_instruction_counts_not_cycles'][:4])
    source=''.join(f'<tr><td>{h(Path(x["path"]).name)}</td><td><code>{x["sha256"]}</code></td></tr>' for x in hashes)
    limits=''.join('<li>'+h(x)+'</li>' for x in m['limits'])
    text=f'''<!doctype html><html lang="es"><meta charset="utf-8"><title>FLTMGR LOCK BTS protegido — Windows 2000 / 386 v38</title>
<style>body{{max-width:1100px;margin:36px auto;padding:0 24px;font:16px/1.55 system-ui;color:#202832}}table{{border-collapse:collapse;width:100%;font-size:14px;margin:18px 0}}td,th{{border:1px solid #cad2dc;padding:8px;text-align:left;vertical-align:top}}code{{overflow-wrap:anywhere}}h1,h2{{line-height:1.25}}.notice{{padding:16px;background:#eef4fa;border-left:4px solid #426a9e}}</style>
<h1>FLTMGR: LOCK BTS con EDX completo y reserva para fallos</h1>
<p class="notice">Versión experimental v38 construida sobre v35. Pasaron {total} comprobaciones offline. La ISO nueva está verificada; la ISO anterior y la VM se conservaron. Aún no se realizó un arranque real de esta versión en 86Box.</p>
<h2>Qué se aplicó</h2><p>Se modifica únicamente la variante exacta FLTMGR de SHA256 <code>{m['source_sha256']}</code>. La selección se realiza una vez en DriverEntry: solo familia 3 y un procesador, con los kernels exactos UP/MP retenidos y sus formas originales o ya optimizadas de InterlockedCompareExchange. 486 o superior, SMP y cualquier identidad/byte no reconocido conservan el cuerpo original. No hay CPUID ni selección de familia en cada operación.</p>
<p>El archivo conserva los bytes originales de la función 0x1953C. En memoria, después de validar su contexto, solo se instala un salto en RVA <b>0x1954A</b>, sustituyendo cinco bytes <code>83 CA 01 8B CF</code>: OR EDX,1; MOV ECX,EDI. El read en 0x19545, PUSH en 0x19549, CALL en 0x19551, retorno de llamada 0x19557 y comparación/salida del bucle no se mueven. La reubicación HIGHLOW del operando del CALL en 0x19553 se conserva fuera del parche.</p>
<h2>EDX</h2><p>El prototipo anterior solo conservaba el bit devuelto en CF. Ahora, tras validar la memoria y con las interrupciones deshabilitadas en el 386 uniprocesador, se lee el DWORD anterior y se ejecuta LOCK BTS bit 0. El mismo valor anterior reconstruye EAX, ESI y <b>EDX = anterior | 1</b>; ECX conserva el destino. No se lee el dato después de actualizarlo. Se recuperan los flags de comparación exitosa y el IF/DF originales, y se retira el comparando que ya había apilado el código original.</p>
<h2>Contextos de fallo</h2><p>La admisión exige un destino de kernel alineado, RAM ordinaria residente y escribible, tablas sin COW/prototipo/cache especial ni páginas grandes, un marco físico por debajo de 32 MiB y fuera del hueco de vídeo. Se rechazan la automapa de páginas y el propio driver. Antes de añadir cualquier escritura de pila se comprueba que hay espacio en la página ya usada por el PUSH original y que el operando no se solapa con el área temporal/marco vivo.</p>
<p>Si no se admite, se ejecutan solo las dos instrucciones entre registros desplazadas y se vuelve al código original en 0x1954F. No se mueve ninguna instrucción que acceda al operando ni el CALL: el CAS original conserva su pila, dirección de retorno y tratamiento #UD/#PF existentes. Se compararon EIP, todos los GPR —incluido EDX—, EFLAGS, ESP y pila viva en fallos, además del resultado completo al salir del bucle y retornar de la función. La memoria del camino frío no se toca desde el helper.</p>
<table><tr><th>Kernel</th><th>Fallo modelado</th><th>EIP original, también conservado por v38</th><th>Contexto idéntico</th></tr>{faults}</table>
<p>Los fallos de la lectura inicial y del PUSH siguen ocurriendo antes de alcanzar el desvío. Los casos protegidos o que cruzan páginas vuelven al CAS original. Se probaron tanto los exports originales como los helpers de CAS que instala el arranque de los kernels actuales.</p>
<h2>Validación</h2><table><tr><th>Grupo</th><th>Casos</th></tr>{rows}</table>
<p>Se probaron varias bases del driver y kernel, rechazo de identidades/imports/opcodes alterados, preservación de reubicaciones, palabras aleatorias, IF inicialmente activo/inactivo, escrituras intercaladas antes de la sección crítica y todos los registros/flags. La paginación y los imports del loader son fixtures explícitos de ejecución; no se afirma que esto reemplace la validación de arranque y paginación en un 386 emulado real.</p>
<table><tr><th>Kernel</th><th>Escritura intercalada</th><th>Instrucciones emuladas, helper actual</th><th>Instrucciones emuladas, BTS protegido</th></tr>{costs}</table>
<p>Estos recuentos son instrucciones retiradas del escenario de pruebas, no ciclos de CPU ni una medición de velocidad de instalación.</p>
<h2>ISO y copias</h2><p>La ISO se generó a partir de v35, conservando ambos kernels, NTDLL, todos los otros archivos y las optimizaciones anteriores. No se integró el protocolo privado experimental de v36. Se actualizó la única copia exacta encontrada, <code>/I386/FLTMGR.SY_</code>, verificando su nombre de miembro y la expansión al hash final. Se revisaron también {iso['outside_i386_media_scan']['additional_cabinets_checked']} CAB adicionales fuera de I386; no había otras copias FLTMGR. Se verificaron todos los nombres/hashes ISO y Joliet, contenido de arranque y preservación del origen. La política de firmas de v35 se mantiene.</p>
<p>ISO: <code>{h(iso['iso'])}</code><br>SHA256 ISO: <code>{iso['sha256']}</code><br>Driver: <code>{h(m['path'])}</code><br>SHA256 driver: <code>{m['sha256']}</code>.</p>
<h2>English</h2><p>The v38 guarded BTS preserves the full incidental EDX DWORD rather than dropping it as caller-volatile. A pre-update snapshot under the existing family-3/UP interrupt-exclusion model supplies EAX/ESI and EDX=old|1; no post-update reread is used. Only five nonfaulting register-only bytes at RVA 0x1954A are detoured. The original read, PUSH, indirect CALL, relocation, return and CAS addresses stay in place.</p>
<p>All {total} offline cases passed, including exact modeled fault GPR/EFLAGS/EIP/SP/live-stack comparisons, the original PUSH fault, loader/family gates, relocation and current boot-detoured kernel CAS forms. Other CPUs/SMP and rejected memory/identity cases retain the original route. The new ISO changes only the compressed FLTMGR payload and preserves v35's kernels and prior optimizations. The VM was not modified and v38 has not yet been live-booted.</p>
<h2>Límites explícitos / explicit limits</h2><ul>{limits}</ul><p>Como el backend 386 existente, se presupone RAM ordinaria sin escritores NMI/DMA sobre el campo. No se promete transparencia del recorrido de instrucciones ante single-step/debug asíncrono, ni recuperación frente a tablas/TLB corruptos o pila de kernel corrupta. Estas exclusiones no se presentan como fallos de acceso ordinarios cubiertos por las pruebas.</p>
<h2>Reproducibilidad</h2><p>En una copia limpia con las salidas v38 ausentes: build_fltmgr_bts_v38.py → test_fltmgr_bts_v38.py → test_fltmgr_bts_extended_v38.py → build_fltmgr_iso_v38.py → verify_fltmgr_media_v38.py → report_fltmgr_bts_v38.py. Cada constructor comprueba los hashes de origen y evita sobrescribir iteraciones existentes.</p>
<p><a href="report.json">Índice completo JSON</a> · <a href="../iteration38-fltmgr-bts-tests.json">Pruebas principales</a> · <a href="../iteration38-fltmgr-bts-extended-tests.json">Pruebas adicionales</a> · <a href="../iteration38-iso.json">Verificación ISO</a>.</p>
<table><tr><th>Script</th><th>SHA256</th></tr>{source}</table></html>'''
    (O/'informe.html').write_text(text,encoding='utf-8')
    print(json.dumps(dict(report=str(O/'informe.html'),tests=total,iso=iso['iso'],sha256=iso['sha256'],vm_modified=False),indent=2),flush=True)


if __name__=='__main__':main()
