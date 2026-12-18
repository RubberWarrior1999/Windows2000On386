"""Bilingual report for BTS/BTR/BTC/NOT research; no release integration."""
import hashlib,html,json
from pathlib import Path
import direct_386_backend as d

R=d.R;O=R/'reports/bit-cas-v37'


def read(name):return json.loads((O/name).read_text())


def main():
    audit=read('audit.json');bts=read('fltmgr-bts-prototype-tests.json')
    btc=read('btc-and-bit-isa-tests.json');btr=read('btr-oldword-tests.json');notr=read('not-review-and-tests.json')
    assert audit['status']=='EXACT_BYTES_REVIEWED_NOT_APPLIED'
    assert bts['status']=='FUNCTION_ABI_PROTOTYPE_PASS_NOT_A_RELEASE_APPROVAL'
    assert btc['status']=='PASS' and btr['status']=='PASS_FULL_OLD_WORD_REQUIREMENT_CONFIRMED'
    assert notr['status']=='REVIEWED_NO_PROVED_LOCK_NOT_LOOP'
    scripts=['audit_bit_cas_v37.py','test_bit_cas_v37.py','test_btc_semantics_v37.py','test_btr_oldword_v37.py','test_not_cas_v37.py','report_bit_cas_v37.py']
    provenance=[]
    for name in scripts:provenance.append(dict(path=str(R/name),sha256=d.sha((R/name).read_bytes())))
    source=Path(audit['manual_function_candidate'].get('source') or next(x['source'] for x in audit['candidates'] if x['module']=='fltmgr.sys'))
    assert d.sha(source.read_bytes())==bts['sha256']==audit['manual_function_candidate']['sha256']
    cases=sum(x['cases'] for x in (bts,btc,btr,notr))
    summary=dict(status='RESEARCH_COMPLETE_NOT_INSTALLED',coverage=dict(native_windows=audit['native_retry_windows'],
        imported_calls=audit['imported_cas_calls'],imported_retry_sites=audit['imported_cas_sites_with_nearby_retry_windows'],
        total_windows=len(audit['all_reviews']),exact_source_images=audit['source_images_verified']),
        algebraic_sites=audit['by_operation'],BTC_approved_sites=0,NOT_approved_sites=0,
        best_BTS_candidate=dict(module='fltmgr.sys',cas_rva=0x19551,bit=0,source_sha256=bts['sha256'],function_rva=0x1953c,
             qualification='Normal-function-ABI laboratory experiment only; incidental EDX/fault/debug context not retained exactly',
             tests='fltmgr-bts-prototype-tests.json'),
        BTR_return_blockers=btr['examples'],NOT_mask_case=notr['actual_pe_mask_counterexample'],
        tests=cases,test_reports=['fltmgr-bts-prototype-tests.json','btc-and-bit-isa-tests.json','btr-oldword-tests.json','not-review-and-tests.json'],
        server2003_offsets_not_reused=True,new_sites_applied=0,iso_modified=False,vm_modified=False,
        source_scripts=provenance,
        limits=['Algebraic candidates are not approved patches','Inherited bounded windows do not recover all control flow or dynamic calls',
                'Symbolic paths do not constitute all-path liveness or aliasing proofs',
                'Emulator instruction counts are not 386 cycles or wall-clock speed measurements',
                'No CPU selector, driver identity guard expansion or media integration was applied by this research'])
    (O/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    h=html.escape;unique={}
    for x in audit['candidates']:
        a=x['analysis'];key=(x['sha256'],x['cas_rva'],a['operation'],a['bit'])
        unique.setdefault(key,x)
    rows=''.join(f'<tr><td>{h(x["module"])}</td><td>{h(x["mode"])}</td><td><code>0x{x["cas_rva"]:x}</code></td><td>{h(x["analysis"]["operation"])}</td><td>{x["analysis"]["bit"]}</td><td>{len(x["analysis"]["conditions"])}</td></tr>' for x in sorted(unique.values(),key=lambda x:(x['module'],x['cas_rva'])))
    sources=''.join(f'<tr><td>{h(Path(x["path"]).name)}</td><td><code>{x["sha256"]}</code></td></tr>' for x in provenance)
    counters=''.join(f'<tr><td><code>0x{x["old"]:08x}</code></td><td><code>0x{x["mask"]:08x}</code></td><td><code>0x{x["original_and_not_mask"]:08x}</code></td><td><code>0x{x["blind_not_target"]:08x}</code></td></tr>' for x in notr['actual_pe_mask_counterexample']['cases'])
    text=f'''<!doctype html><html lang="es"><meta charset="utf-8"><title>Windows 2000 / 386: BTS, BTR, BTC y NOT</title>
<style>body{{max-width:1100px;margin:36px auto;padding:0 24px;font:16px/1.55 system-ui;color:#202832}}table{{border-collapse:collapse;width:100%;font-size:14px;margin:18px 0}}td,th{{border:1px solid #c9d1db;padding:8px;vertical-align:top;text-align:left}}code{{overflow-wrap:anywhere}}.notice{{padding:16px;background:#eff4fa;border-left:4px solid #426b9e}}h1,h2{{line-height:1.25}}</style>
<h1>Bucles CAS para BTS, BTR, BTC y NOT</h1>
<p class="notice">Investigación y pruebas offline. No se modificaron la VM, los binarios instalados ni la ISO. No se reutilizan los offsets de Server 2003: cada dirección inferior corresponde a los binarios exactos de Windows 2000 del proyecto.</p>
<h2>LOCK BTS y LOCK BTR</h2><p>Se revalidaron hashes y bytes de {audit['source_images_verified']} imágenes fuente. Se revisaron 273 ventanas inline y 399 llamadas importadas; 97 sitios importados tienen saltos de vuelta cercanos. Hay 385 ventanas en total, incluidas variantes de un mismo sitio. El análisis encontró 32 sitios algebraicos BTS y 12 BTR. Son relaciones entre el valor esperado y el deseado, no autorizaciones de parche.</p>
<p>El candidato más claro donde basta el bit anterior es <b>FLTMGR.SYS, CAS RVA 0x19551, BTS bit 0</b>, dentro de la función 0x1953C. Después del bucle solo se usa AL &amp; 1 para devolver 0 o 0xC01C000B. El prototipo, aplicado solo a memoria de pruebas, usa LOCK BTS [EDI],0; SETC AL y conserva el TEST y epílogo originales.</p>
<p>Pasaron {bts['cases']} casos con palabras variadas, escrituras intercaladas y fallos modelados. Coinciden estado devuelto, memoria, registros no volátiles, ECX, limpieza de pila y flags definidos. El resultado incidental de EDX cambia: el original conserva un DWORD completo derivado del valor anterior y el prototipo no lo reconstruye. Las direcciones internas de ciertos fallos también cambian. Por eso no se integró en una versión de instalación. Los recuentos de instrucciones del JSON no miden ciclos ni tiempos reales.</p>
<p>En <b>RPCRT4.DLL 0x15FDB (BTR bit 2) y 0x19744 (BTR bit 1)</b>, 32 pruebas de los bytes reales en CPL3 confirmaron que EAX devuelve el valor anterior completo. Dos palabras pueden tener el mismo bit anterior, pero requerir retornos distintos. No se puede sustituir ese contrato genérico por CF; una optimización más estrecha en un llamador necesitaría otra prueba.</p>
<h2>LOCK BTC</h2><p>No se demostró una relación <code>nuevo = anterior XOR máscara de un único bit</code> en las ventanas revisadas. Los 40 tramos con XOR incluyen puesta a cero de registros y comparación de identidades. En dos, la transformación del dato real era BTS, aunque apareciera un XOR auxiliar.</p>
<p>Se ejecutaron {btc['cases']} pruebas CPL3 de BTS/BTR/BTC, índices y un contraejemplo condicional de NTDLL. Un BTC de memoria con índice en registro puede acceder a un DWORD vecino: índice 32 invierte el bit 0 del siguiente DWORD; índice -1 accede al anterior. En cambio, el desplazamiento del 386 usado para construir <code>1 &lt;&lt; CL</code> enmascara la cuenta a cinco bits. Se comprobó que normalizar el índice restaura el destino del ejemplo, pero aún habría que conservar registros, flags y fallos. No se inventó un sitio Windows para esta prueba de ISA.</p>
<h2>LOCK NOT</h2><p>En las 385 ventanas no se encontró un candidato demostrado a <code>nuevo = ~anterior</code>, tampoco mediante XOR con 0xFFFFFFFF. El NOT encontrado en <b>NTKRNLMP RVA 0x55ADF, CAS 0x55AF1</b> complementa una máscara separada: la operación es <code>anterior &amp; ~máscara</code>. No complementa el dato compartido.</p>
<table><tr><th>Valor inicial</th><th>Máscara</th><th>Original AND ~máscara</th><th>LOCK NOT ciego</th></tr>{counters}</table>
<p>Pasaron {notr['cases']} comprobaciones: referencia de bytes reales, NOT en CPL3 con flags conservados y carreras que demuestran que una lectura posterior no recupera de forma fiable el valor anterior. LOCK NOT no devuelve el valor antiguo y no modifica los flags; si el código dependiera de los flags del CAS habría que conservar ese contrato.</p>
<h2>English summary</h2><p>The exact-source review covered 273 inline windows and 399 imported CAS calls, including 97 imported retry sites, over 117 source images. There are 32 algebraic BTS and 12 BTR sites. FLTMGR CAS RVA 0x19551 has an old-bit-only normal return contract and passed a 136-case function-ABI prototype. Its incidental volatile EDX result and certain internal fault PCs are not bit-identical, so no release patch was applied.</p>
<p>RPCRT4's bit-clear helpers at 0x15FDB and 0x19744 return a full old DWORD. No verified one-bit XOR/BTC or full-word complement/NOT CAS loop was found in the bounded windows. BTC register indices have a memory-addressing hazard when replacing masked shifts. NTKRNLMP 0x55AF1 clears bits selected by a complemented separate mask; it is not NOT of the shared word. All {cases} offline cases passed within their explicit fixture limits. This is neither a live 386 benchmark nor a compatibility guarantee.</p>
<h2>Fuentes de ISA y límites</h2><p>Contraste con el manual original de Intel, alojado en MIT: <a href="https://pdos.csail.mit.edu/6.828/2018/readings/i386.pdf">80386 Programmer’s Reference Manual</a>, <a href="https://pdos.csail.mit.edu/6.828/2018/readings/i386/NOT.htm">NOT: operación y flags</a>. Las pruebas de direcciones y CF usan instrucciones reales en Unicorn; no sustituyen validación de paginación ni de granuralidad de acceso en hardware 386.</p>
<p>La búsqueda hereda límites de 512 bytes hacia atrás y 96 hacia delante, o ventanas de llamadas importadas. Definiciones lejanas, control de flujo complejo, llamadas resueltas dinámicamente y alias de memoria pueden quedar sin resolver. La propagación simbólica de descubrimiento no es una prueba de todos los caminos. No se afirma que no existan más oportunidades en el sistema.</p>
<h2>Catálogo algebraico: requiere pruebas adicionales</h2><table><tr><th>Módulo</th><th>Modo</th><th>CAS RVA</th><th>Operación</th><th>Bit</th><th>Condiciones previas en la ventana</th></tr>{rows}</table>
<h2>Reproducibilidad</h2><p>En una copia limpia con la carpeta de salida nueva ausente: <code>python audit_bit_cas_v37.py</code>; después <code>python test_bit_cas_v37.py</code>, <code>python test_btc_semantics_v37.py</code>, <code>python test_btr_oldword_v37.py</code>, <code>python test_not_cas_v37.py</code> y <code>python report_bit_cas_v37.py</code>.</p>
<p><a href="summary.json">Resumen JSON</a> · <a href="candidates.csv">Offsets y clasificación CSV</a> · <a href="audit.json">Contextos y hashes completos</a> · <a href="fltmgr-bts-prototype-tests.json">Prototipo BTS</a> · <a href="btc-and-bit-isa-tests.json">BTC e ISA</a> · <a href="btr-oldword-tests.json">Retornos BTR</a> · <a href="not-review-and-tests.json">NOT y contraejemplos</a>.</p>
<table><tr><th>Script</th><th>SHA256</th></tr>{sources}</table></html>'''
    (O/'informe.html').write_text(text,encoding='utf-8')
    print(json.dumps(dict(report=str(O/'informe.html'),cases=cases,BTS_algebraic=32,BTR_algebraic=12,BTC_proved=0,NOT_proved=0,new_sites_applied=0),indent=2),flush=True)


if __name__=='__main__':main()
