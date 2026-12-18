"""Bilingual exact-offset record of v35 user native atomics and exclusions."""
import json,csv,collections,html,shutil
from pathlib import Path
from datetime import datetime,timezone
import direct_386_backend as d
R=d.R;O=R/'installer-v35';OUT=R/'reports/user-atomics-v35'
def load(p):return json.loads(Path(p).read_text())

def main():
    m=load(O/'user-atomics.json');iso=load(R/'reports/iteration35-iso.json');assert iso['status']=='PASS'
    paths=[R/f'reports/{n}' for n in ('iteration35-user-tests.json','iteration35-image-compatibility-tests.json','iteration35-startup-guard-tests.json')]
    tests=[load(x) for x in paths];assert all(x['status']=='PASS' for x in tests);cases=sum(x['cases'] for x in tests)
    offsets=[];modules=[];new_ops=collections.Counter();helpers=[]
    for row in m['modules']:
        assert d.sha(Path(row['path']).read_bytes())==row['sha256'];new=[p for p in row['selected'] if not p.get('inherited')]
        new_ops.update(p['operation'] for p in new)
        modules.append(dict(module=row['module'],source_sha256=row['original_sha256'],sha256=row['sha256'],path=row['path'],new_sites=len(new),selected_sites=len(row['selected']),
            preferred_base=hex(row['original_base']),image_size=row['image_size'],checksum=row['checksum'],operations=dict(collections.Counter(p['operation'] for p in new))))
        for plan in row['selected']:
            op=plan['operation'];native='LOCK ADD / same flags' if op in ('InterlockedIncrement','InterlockedExchangeAdd','inline_inc') else 'LOCK SUB 1; CMC' if op in ('InterlockedDecrement','inline_dec') else 'v34 inherited native ADD'
            offsets.append(dict(module=row['module'],source_sha256=row['original_sha256'],output_sha256=row['sha256'],rva=hex(plan['rva']),operation=op,native=native,new=not plan.get('inherited'),
                old_bytes=plan['window_bytes'],new_bytes=plan.get('replacement_bytes',json.dumps(plan['patches'])),helper_rva=hex(plan['thunk_rva']) if plan.get('thunk_rva') else '',
                proof=json.dumps(plan.get('proof',{}),ensure_ascii=False),control_flow=plan.get('control_flow_evidence','Inherited exact v34 site')))
        for helper in row['helpers']:helpers.append(dict(module=row['module'],source_sha256=row['original_sha256'],**helper))
    assert sum(new_ops.values())==m['new_sites']==1204
    with (OUT/'offsets.csv').open('w',newline='',encoding='utf-8-sig') as f:
        writer=csv.DictWriter(f,fieldnames=list(offsets[0]));writer.writeheader();writer.writerows(offsets)
    (OUT/'helpers.json').write_text(json.dumps(helpers,indent=2)+'\n')
    data=dict(status='OFFLINE_TESTED_EXPERIMENTAL',iteration=35,utc=datetime.now(timezone.utc).isoformat(),iso=iso,new_sites=m['new_sites'],selected_sites=m['selected_sites'],
        user_images=len(modules),distinct_module_names=len({x['module'] for x in modules}),new_operations=dict(new_ops),shared_helpers=len(helpers),modules=modules,test_cases=cases,
        tests=[dict(path=str(p),status=t['status'],cases=t['cases']) for p,t in zip(paths,tests)],
        selection=m['selection'],kernel_changed=False,ntdll_changed=False,vm_modified=False,
        preserved='All v34 optimized sites retained, including the 15 RPCRT4 imported increments and WinHTTP native ADD sites when rebuilt. Existing shared KERNEL32 XCHG remains.',
        call_contract='Only complete return-value overwrites on every proved path before a read, call, escape or another potentially faulting instruction. Other GPRs, arithmetic flags, argument cleanup and atomic write cycles compared.',
        native_operations='INC uses LOCK ADD 1; DEC uses LOCK SUB 1 plus CMC to preserve AF and CF; discarded ExchangeAdd uses LOCK ADD with its original delta. No shared-memory reread reconstructs an atomic return value.',
        hooks='A PIC guard at every substituted call checks the actual IAT pointer and the exact known callee bytes, allowing the UP F0/NOP variant. Changed IAT/code tail-relays with original incoming registers, flags and argument stack.',
        raw_images='Pure raw-byte PE checksum cross-checked independently; no pefile.write() serialization of parsed imports/delay imports. Original sections and relocation tables remain byte-for-byte unchanged.',
        exclusions='Live returned values, unproved indirect entry points, interior control-flow targets, TLS/managed/embedded-signature layouts and exact-header guarded sources retain original handling. No generic conditional CAS converted blindly.',
        limitations='Static reachability is not execution evidence. No Windows boot/fresh install or wall-clock performance measurement. Guard-page/real interrupt delivery and physical CPU reserved-flag behavior are not hardware-tested. Imported-call internal fault/debug/return PCs change; no claim of complete 386 compatibility.',
        dependencies=dict(source_iso=iso['source'],source_iso_sha256=iso['source_sha256'],ntdll_sha256=m['ntdll_selection']['sha256'],
            final_manifest=str(O/'user-atomics.json'),audit=str(OUT/'audit.json'),validated=str(OUT/'validated.json'),extra_media_review=str(OUT/'extra-media-review.json')),
        architecture_references=['https://cdrdv2-public.intel.com/774492/325383-sdm-vol-2abcd.pdf','https://learn.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-interlockedincrement','https://learn.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-interlockeddecrement'])
    (OUT/'report.json').write_text(json.dumps(data,indent=2)+'\n')
    def tr(values):return '<tr>'+''.join('<td>'+html.escape(str(x))+'</td>' for x in values)+'</tr>'
    table=''.join(tr((x['module'],x['source_sha256'][:16],x['new_sites'],', '.join(f'{k}: {v}' for k,v in x['operations'].items()),x['sha256'])) for x in sorted(modules,key=lambda x:(x['module'],x['source_sha256'])))
    body=f'''<!doctype html><html lang="es"><meta charset="utf-8"><title>Windows 2000 / 386 — v35 user atomics</title><style>body{{font:16px system-ui;max-width:1150px;margin:36px auto;padding:0 22px;line-height:1.55}}table{{border-collapse:collapse;width:100%;font-size:13px}}th,td{{border:1px solid #bbb;padding:6px;text-align:left;overflow-wrap:anywhere}}code{{background:#eee;padding:2px}}.limit{{background:#fff4de;border-left:4px solid #ba7d16;padding:12px}}pre{{white-space:pre-wrap;background:#f1f2f4;padding:12px}}</style>
    <h1>Windows 2000 / 386 — v35: operaciones atómicas en modo usuario</h1><p>{data['utc']}</p>
    <p>ISO: <b>{html.escape(iso['iso'])}</b><br>SHA-256: <code>{iso['sha256']}</code></p>
    <p>Se añadieron <b>1.204 sitios</b> en <b>227 imágenes de 226 nombres de módulo</b>. Las nuevas sustituciones son 840 llamadas a InterlockedIncrement, 338 a InterlockedDecrement, 3 a InterlockedExchangeAdd y 23 secuencias inline (4 incrementos y 19 decrementos). Se conservan las optimizaciones de v34.</p>
    <p>Las tres suites terminaron con <b>{cases:,} pruebas aprobadas</b>: {tests[0]['cases']:,} de ejecución de los PE finales en CPL3, {tests[1]['cases']} de integridad/compatibilidad y {tests[2]['cases']} de guardas de inicio para cada operación importada. Son pruebas offline, no un arranque de Windows.</p>
    <h2>Qué se sustituyó</h2><p>Los incrementos de resultado descartado usan ADD con LOCK; los decrementos usan SUB 1 seguido de CMC para conservar también AF y CF. ExchangeAdd conserva su delta y flags mediante ADD con LOCK. Se exige que EAX se sobrescriba completamente en todas las rutas antes de leerse, escapar, llamar a otra función o encontrar otro acceso potencialmente fallido. No se usa una lectura posterior de memoria para reconstruir un retorno atómico.</p>
    <p>Se revisaron instrucciones directas y llamadas importadas. InterlockedExchange ya aprovecha el XCHG compartido de KERNEL32 introducido en v34; no se duplicó su parche en cada módulo. Los CAS condicionados y operaciones cuyo valor devuelto sigue vivo conservan la ruta anterior.</p>
    <p>La selección se hace al cargar cada imagen, reutilizando el modo de CPU de NTDLL: familia 3 y un procesador. En otras CPUs permanece el código original. No hay CLI/STI, CPUID, accesos a PTE ni comprobaciones de familia por operación en Ring 3.</p>
    <h2>Hooks e integridad</h2><p>Los helpers se comparten por operación/IAT dentro de cada DLL para reducir tamaño. Cada llamada sustituida comprueba su IAT y los bytes de la función original; si encuentra un hook posterior, transfiere el control a la función importada con registros, flags y argumentos de entrada conservados. Se probaron hooks por IAT, cambios del código de KERNEL32, destinos nulos, variantes UP y bases relocadas.</p>
    <p>Una comprobación detectó normalización de datos por pefile al calcular el checksum de ATL. La construcción v35 calcula el checksum directamente sobre los bytes emitidos y lo contrasta con una vista PE sin parsear directorios. Todos los bytes de las secciones originales y las tablas de relocaciones se verificaron. Ambos kernels y NTDLL permanecen idénticos a v34.</p>
    <p>Se comprobó que el crecimiento no introduce un nuevo solapamiento de rangos preferidos con las imágenes usadas por el manejador fijo de compatibilidad. Es una comprobación estática; no sustituye observar las direcciones reales del cargador.</p>
    <h2>Cobertura y exclusiones</h2><p>Entre los módulos hay OLE32, SHELL32, CRYPT32, ADVAPI32, RPCRT4, MSHTML, JScript, VBScript, componentes multimedia y de red. También se analizaron las secuencias inline de WINHTTP, IMM32, USER32, AUTOCHK, AUTOCONV y AUTOFMT. La copia antigua de MSVCP50 en WINNTUPG se auditó de forma independiente y recibió seis sustituciones seguras.</p>
    <p>Se conservaron tres candidatos cuya entrada no pudo demostrarse o tenía un destino interior: dos en IPSECSNP y uno en MSVBVM50. Los resultados vivos, fuentes con guardas de cabecera exactas (por ejemplo TXFAUX/UPDATE), TLS no validado y casos sin prueba suficiente no se convirtieron. <a href="validated.json">Decisiones de flujo de control</a> · <a href="audit.json">Inventario y exclusiones de liveness</a>.</p>
    <div class="limit"><b>Límites:</b> falta arrancar e instalar Windows con esta ISO y medir el uso real del manejador. No se promete compatibilidad completa ni una mejora porcentual de velocidad. En las sustituciones de llamadas cambian los puntos internos de depuración/retorno/excepción; se contrastaron registros, flags y la dirección del fallo de operando. La VM y la ISO v34 no se modificaron.</div>
    <h2>English record</h2><p>v35 adds 1,204 native atomic sites across 227 exact user images (226 module names): 840 discarded-result Increment calls, 338 Decrement calls, three ExchangeAdd calls and 23 inline sequences. Existing v34 optimizations remain. All {cases:,} offline checks passed; no live Windows boot or performance claim is made.</p>
    <p>Strict all-path liveness and entry/export/relocated-pointer reachability precede patching. Native LOCK ADD / SUB + CMC preserve arithmetic flags, memory effects and observable registers without a racing read-back. Per-call PIC IAT/callee guards respect later hooks and tail-relay with the original incoming state. CPU mode is selected once at image load; user code contains no CLI/STI, PTE access or per-operation CPU probe.</p>
    <p>Raw PE checksums avoid parsed-directory serialization; original section bytes and relocation tables are retained. Kernel and NTDLL payloads are unchanged. Every matching CAB member and compressed main file is expanded and SHA-256 verified; compressed member filenames, ISO/Joliet content and boot metadata are checked. Original Microsoft catalogs and the existing signature policy remain; fresh-install signature/SFC behavior is not validated.</p>
    <h2>Offsets y reproducción / offsets and reproduction</h2><p><a href="offsets.csv">Los 1.221 sitios seleccionados, incluidos 17 heredados</a> · <a href="helpers.json">Helpers, bytes y guardas</a> · <a href="report.json">Informe y hashes completos</a> · <a href="../../installer-v35/user-atomics.json">Manifiesto de construcción</a>.</p>
    <pre>python audit_user_atomics_v35.py
python validate_user_candidates_v35.py
python prepare_user_media_v35.py
python audit_extra_user_media_v35.py
python build_user_atomics_v35.py
python test_user_atomics_v35.py
python verify_user_images_v35.py
python test_user_startup_guards_v35.py
python build_user_iso_v35.py
python report_user_atomics_v35.py</pre>
    <p>Partir de fuentes exactas y de la ISO v34 cuyo hash consta arriba. Los scripts de medios rechazan destinos finales ya existentes; no reconstruyen a partir de una ISO arbitraria.</p>
    <h2>Binarios / binaries</h2><table><tr><th>Módulo</th><th>SHA fuente (prefijo)</th><th>Sitios nuevos</th><th>Operaciones nuevas</th><th>SHA-256 final</th></tr>{table}</table>
    <p>Referencias: <a href="https://cdrdv2-public.intel.com/774492/325383-sdm-vol-2abcd.pdf">Intel instruction reference</a>, <a href="https://learn.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-interlockedincrement">Microsoft InterlockedIncrement</a>, <a href="https://learn.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-interlockeddecrement">Microsoft InterlockedDecrement</a>.</p></html>'''
    (OUT/'notes.html').write_text(body,encoding='utf-8')
    files=['audit_user_atomics_v35.py','validate_user_candidates_v35.py','prepare_user_media_v35.py','audit_extra_user_media_v35.py','build_user_atomics_v35.py','pe_append_raw_v35.py','test_user_atomics_v35.py','test_user_startup_guards_v35.py','verify_user_images_v35.py','build_user_iso_v35.py','report_user_atomics_v35.py',
        'audit_interlocked_v34.py','build_interlocked_v34.py','test_interlocked_v34.py','test_user_native_atomics_v33.py','direct_386_backend.py','dead_xadd_analysis.py','rewrite_blocks_386.py','pe_append_386.py','test_direct_386_backend.py','test_kernel_386.py','build_direct_iso_v31.py','build_user_atomics_iso_v33.py','build_v24_pci_iso.py']
    snapshot=OUT/'sources';snapshot.mkdir(exist_ok=True);hashes={}
    for name in files:shutil.copyfile(R/name,snapshot/name);hashes[name]=d.sha((snapshot/name).read_bytes())
    (OUT/'source-hashes.json').write_text(json.dumps(hashes,indent=2)+'\n')
    print('v35',len(modules),'images',m['new_sites'],'new sites',cases,'offline cases',iso['sha256'],flush=True)
if __name__=='__main__':main()
