"""Bilingual reproducible record of approved atomics and retained CAS loops."""
import json,csv,collections,html,shutil
from pathlib import Path
from datetime import datetime,timezone
import direct_386_backend as d
R=d.R;O=R/'installer-v34';OUT=R/'reports/interlocked-v34'
def load(p):return json.loads(Path(p).read_text())

def main():
    user=load(O/'interlocked.json');audit=load(OUT/'audit.json');iso=load(R/'reports/iteration34-iso.json');assert iso['status']=='PASS'
    test_paths=[R/f'reports/{x}' for x in ('iteration34-tests.json','iteration34-kernel-exchange-tests.json','iteration34-compatibility-tests.json')]
    tests=[load(x) for x in test_paths];assert all(x['status']=='PASS' for x in tests)
    assert tests[1]['kernel_sha256']==user['kernel_sha256']==d.sha((O/'ntoskrnl.exe').read_bytes())
    offsets=[];binary_rows=[];applied={}
    for mod in user['modules']:
        assert d.sha(Path(mod['path']).read_bytes())==mod['sha256'];binary_rows.append(dict(module=mod['module'],sha256=mod['sha256'],source_sha256=mod['original_sha256'],path=mod['path']))
        for plan in mod['selected']:
            if plan['kind']=='bswap_function':continue
            ops='XCHG' if plan['kind']=='exchange_function' else 'LOCK ADD 1' if plan['kind']=='imported_increment_discarded' else 'ADD; original LOCK retained' if plan['kind']=='v33_native_add' else 'LOCK ADD 1 / original INC removed' if plan['delta']==1 else 'LOCK SUB 1; CMC'
            offsets.append(dict(domain='user',module=mod['module'],source_sha256=mod['original_sha256'],output_sha256=mod['sha256'],rva=hex(plan['rva']),kind=plan['kind'],operation=ops,
                old_bytes=plan['window_bytes'],new_bytes=plan.get('replacement_bytes',json.dumps(plan['patches'])),helper_rva=hex(plan['thunk_rva']) if plan.get('thunk_rva') else '',
                proof=plan.get('proof',plan.get('return_contract',''))))
            if plan['kind']=='exchange_function':applied[(mod['original_sha256'],plan['rva']+10 if plan['window_bytes'][20:22]=='f0' else plan['rva']+11)]='whole exported InterlockedExchange / native XCHG'
    for name in ('ntoskrnl.exe','ntkrnlmp.exe'):
        m=load(O/(name+'.manifest.json'));raw=(O/name).read_bytes();assert d.sha(raw)==m['output_sha256'];binary_rows.append(dict(module=name,sha256=m['output_sha256'],path=str(O/name)))
        for plan in m.get('v34_native_exchange',{}).get('selected',[]):
            offsets.append(dict(domain='kernel',module=name,source_sha256=m['config']['sha'],output_sha256=m['output_sha256'],rva=hex(plan['rva']),kind='unconditional_exchange_loop',operation='XCHG',
                old_bytes=plan['window_bytes'],new_bytes=plan['thunk_bytes'],helper_rva=hex(plan['thunk_rva']),proof='Exact CMPXCHG [ECX],EDX / JNE self; UP/386 RAM and fault guards'))
            applied[(m['config']['sha'],plan['rva'])]='native XCHG with original cold restoration'
    for mod in load(O/'direct-drivers.json')['modules']:
        if 'v34_native_exchange' not in mod:continue
        assert d.sha(Path(mod['path']).read_bytes())==mod['sha256'];binary_rows.append(dict(module=mod['module'],sha256=mod['sha256'],source_sha256=mod['original_sha256'],path=mod['path']))
        for plan in mod['selected']:
            if not plan.get('native_unconditional_exchange'):continue
            offsets.append(dict(domain='driver',module=mod['module'],source_sha256=mod['original_sha256'],output_sha256=mod['sha256'],rva=hex(plan['rva']),kind='unconditional_exchange_loop',operation='XCHG',old_bytes=plan['window_bytes'],new_bytes=plan['thunk_bytes'],helper_rva=hex(plan['thunk_rva']),proof='Exact two-instruction loop; old initializer, size, relocation and cold-fault contract retained'))
            applied[(mod['original_sha256'],plan['rva'])]='native XCHG / exact updated module identity'
    fields=['domain','module','source_sha256','output_sha256','rva','kind','operation','old_bytes','new_bytes','helper_rva','proof']
    with (OUT/'offsets.csv').open('w',newline='',encoding='utf-8-sig') as f:
        writer=csv.DictWriter(f,fieldnames=fields);writer.writeheader()
        for row in offsets:writer.writerow(dict(row,proof=json.dumps(row['proof'],ensure_ascii=False) if isinstance(row['proof'],dict) else row['proof']))
    prior=load(R/'reports/native-atomic-opportunities/loop-review.json');decisions=[]
    for row in prior['loops']:
        action=applied.get((row['sha256'],row['cmp_rva']))
        decisions.append(dict(module=row['module'],source_sha256=row['sha256'],rva=hex(row['cmp_rva']),validated=row['validated'],mode=row['mode'],applied=bool(action),
            decision=action or 'Retain CAS: no proved whole-window replacement with its observable conditions/results/flags/fault path',review=row['review']))
    (OUT/'cas-decisions.json').write_text(json.dumps(decisions,indent=2)+'\n')
    import_counts=collections.Counter(c['name'] for row in audit['all_import_images'] for c in row['calls'])
    exchange_targets=collections.Counter(c['dll'].lower() for row in audit['all_import_images'] for c in row['calls'] if c['name']=='InterlockedExchange')
    definitions=[]
    for row in audit['all_import_images']:
        for ex in row['exports']:
            if ex['name']!='InterlockedExchange':continue
            p=d.pefile.PE(row['source']);ins=[]
            for i in d.MD.disasm(p.get_data(ex['rva'],32),ex['rva']):
                ins.append(dict(rva=hex(i.address),bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str))
                if i.mnemonic=='ret':break
            definitions.append(dict(module=row['module'],source_sha256=row['sha256'],export_rva=hex(ex['rva']),original_instructions=ins,
                action='Already native XCHG; retained' if row['module']=='ntkrnlmp.exe' else 'Native XCHG selected only on family 3 / UP'))
    imported_cas=[]
    rpc=next(x for x in audit['core_modules'] if x['module']=='rpcrt4.dll')
    for call in rpc['calls']:
        if call['name']!='InterlockedCompareExchange':continue
        imported_cas.append(dict(rva=hex(call['rva']),retry_windows=call['retry_windows'],applied=False,
            reason='Returned full old value and desired-value scratch registers or conditional insertion remain observable; native OR/AND/BTS cannot supply a full old word without a racing reread'))
    (OUT/'imported-cas-review.json').write_text(json.dumps(imported_cas,indent=2)+'\n')
    core=[]
    for row in audit['core_modules']:
        plans=[x for x in offsets if x['domain']=='user' and x['source_sha256']==row['sha256']]
        core.append(dict(module=row['module'],source_sha256=row['sha256'],source=row['source'],direct_candidates=len(row['direct_instructions']),calls=dict(collections.Counter(c['name'] for c in row['calls'])),native_operations_already_present=row['native_operations'],approved=len(plans),exclusions=row['increment_exclusions']))
    data=dict(status='OFFLINE_TESTED_EXPERIMENTAL',iteration=34,utc=datetime.now(timezone.utc).isoformat(),iso=iso,tests=tests,test_report_paths=list(map(str,test_paths)),test_cases=sum(x['cases'] for x in tests),
        approved=dict(kernel_unconditional_exchange_loops=103,driver_unconditional_exchange_loops=43,user_exchange_function_variants=2,internal_discarded_increments=7,internal_discarded_decrements=6,imported_discarded_increment_calls=15,inherited_v33_native_add_sites=90),
        core_review=core,static_import_counts=dict(import_counts),interlocked_exchange_targets=dict(exchange_targets),definitions=definitions,exact_sources_reviewed=audit['images_inspected'],
        scope='632 exact import/core images; direct candidates and imported calls, including bounded register aliases. Static references include binary variants; they are not dynamic invocation counts.',
        selection=user['selection'],kernel_driver_identity_policy='Keep original and v31/v32 identities and add exact v34 checksum alternatives with unchanged module name/size/opcode guards',
        remaining_cas='Conditional reference counters, pointer/list insertions, full old-value users and retry side effects retain existing CAS routes; no generic CAS replaced by a blind unconditional operation.',
        faults='Privileged native XCHG keeps PTE/COW/cache/RAM/IF guards and restores original code/state before rejected memory accesses. Inline user instruction replacements compare exact synchronous fault state. Export/call ABI substitutions propagate access faults, but internal debug PCs and scratch exception contexts can change.',
        limitations='No live Windows boot, fresh install, hardware SMP, real interrupt delivery or wall-clock performance validation. CPU AC reserved-bit behavior, PTE admission and NtProtect syscall outcomes are modeled in the offline instruction emulator. No guarantee of complete compatibility.',
        source_architecture_references=['https://cdrdv2-public.intel.com/774492/325383-sdm-vol-2abcd.pdf','https://learn.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-interlockedexchange','https://learn.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-interlockedincrement'],
        binaries=binary_rows,vm_modified=False,old_iso_preserved=True)
    (OUT/'report.json').write_text(json.dumps(data,indent=2)+'\n')
    def tr(values):return '<tr>'+''.join('<td>'+html.escape(str(v))+'</td>' for v in values)+'</tr>'
    table=''.join(tr((x['module'],x['source_sha256'][:16],x['direct_candidates'],x['approved'])) for x in core)
    binary_table=''.join(tr((x['module'],x['sha256'])) for x in binary_rows)
    body=f'''<!doctype html><html lang="es"><meta charset="utf-8"><title>Windows 2000 / 386 — v34 atomics</title><style>body{{font:16px system-ui;max-width:1100px;margin:40px auto;padding:0 24px;line-height:1.55}}table{{border-collapse:collapse;width:100%;font-size:14px}}td,th{{border:1px solid #bbb;padding:7px;text-align:left;overflow-wrap:anywhere}}code{{background:#eee;padding:2px}}.limit{{border-left:4px solid #c87b00;padding:12px;background:#fff4dd}}</style>
    <h1>Windows 2000 / 386: operaciones atómicas v34</h1><p>{data['utc']}</p>
    <p>ISO nueva: <b>{html.escape(iso['iso'])}</b><br>SHA-256: <code>{iso['sha256']}</code></p>
    <p>Se aplicaron <b>148 variantes de intercambio mediante XCHG</b>: 103 bucles del kernel UP, 43 bucles en cinco drivers y dos variantes de KERNEL32!InterlockedExchange. Además, 7 incrementos internos, 6 decrementos y 15 llamadas con resultado descartado. Se conservan las 90 sustituciones de v33.</p>
    <p>Pasaron <b>{data['test_cases']} pruebas</b> sobre los binarios finales: {', '.join(str(t['cases']) for t in tests)} casos en las tres suites. Selección al arrancar/cargar: familia 3 y un procesador; familia 4 o superior conserva la ruta original. No hay CLI/STI en Ring 3 ni comprobaciones de CPU por operación.</p>
    <h2>Funciones y llamadas compartidas</h2><p>Se localizaron 1.967 referencias estáticas a InterlockedExchange entre variantes: 616 importan KERNEL32 y 1.351 NTOSKRNL. El export del kernel MP ya usa XCHG (RVA 0x6738C); el del kernel UP (CAS en 0x64232) se incluye en los 103. Las llamadas existentes aprovechan la función compartida; no se parchean innecesariamente 1.967 llamadas.</p>
    <p>KERNEL32 conserva el slot de LockPrefixTable en RVA 0xB5F2: tanto F0 como NOP son seguros delante de XCHG, que sigue siendo atómica sin prefijo explícito. El valor anterior vuelve en EAX; se conservan EDX, ECX, los demás registros, RET 8 y los flags finales de la comparación exitosa.</p>
    <h2>Incrementos, decrementos y flags</h2><p>Descartar EAX no basta para usar INC: CF puede seguir vivo. Los incrementos aprobados emplean ADD con LOCK donde existía. Para los decrementos se utiliza SUB 1 seguido de CMC: así AF procede de la resta y CF coincide con el XADD(-1) original. La prueba de descarte exige una sobrescritura completa en todas las rutas antes de leer el resultado o encontrar otro acceso potencialmente fallido.</p>
    <p>CSRSRV no tenía DllMain: recibe un callback mínimo que devuelve TRUE tras la selección, sin alterar sus inicializadores exportados. RPCRT4 tiene 15 llamadas optimizadas a InterlockedIncrement, con guardas de IAT y de los bytes exactos de la función importada (variantes UP/MP), y rollback correcto de relocaciones si falla restaurar la protección.</p>
    <table><tr><th>Módulo/variante</th><th>SHA fuente (prefijo)</th><th>Candidatos directos</th><th>Cambios nuevos</th></tr>{table}</table>
    <h2>Bucles que se conservan</h2><p>Los 11 sitios importados de InterlockedCompareExchange de RPCRT4 fueron revisados. Los bucles de OR/AND siguen necesitando el valor anterior completo o resultados de registros; las inserciones dependen de condiciones. BTS/BTR/BTC solo devuelven un bit en CF. Leer después la memoria para reconstruir el valor anterior introduciría una carrera. Se conserva también el contraejemplo de NTDLL 0x3387D documentado en v33: un BTS incondicional puede convertir un puntero nulo en 2 y comunicar éxito incorrectamente.</p>
    <p>MSVCRT, en la variante examinada, ya contiene XCHG y LOCK OR, sin instrucciones directas CMPXCHG/XADD ni importaciones Interlocked candidatas. No se modifica.</p>
    <p>Los drivers modificados son FIPS (1), IPSEC (1), SRV (1), ACPI (2) y NWSIPX32 (38). Sus tamaños, relocaciones, inicializadores y RVAs originales permanecen; ambos kernels admiten las identidades antiguas y las nuevas exactas. Los manejadores aritméticos de excepciones y las políticas de CX8/heap permanecen.</p>
    <div class="limit"><b>Límites:</b> la VM no se abrió ni modificó. Falta arrancar e instalar Windows con esta ISO. Las sustituciones de función/call preservan su contrato normal y propagan fallos de acceso; no prometen PCs internos ni registros temporales idénticos en el contexto de depuración de una excepción. Las sustituciones inline sí comparan sus fallos síncronos exactos. No se midió rendimiento real ni se garantiza ausencia de fallos futuros.</div>
    <h2>English record</h2><p>v34 implements 148 XCHG exchange variants (103 UP-kernel loops, 43 driver loops, two KERNEL32 function variants), seven internal discarded-result increments, six decrements and 15 imported discarded-result increment calls. The 90 v33 native ADD sites remain enabled against the updated exact NTDLL identity. All {data['test_cases']} offline cases passed.</p>
    <p>Unconditional exchange is not a conditional CAS. Returned old words, predicates, flags, retry effects and access failures were checked. Conditional reference counters, pointer/list insertions and old-value consumers retain their prior CAS handling. No user CLI/STI, shared-memory reread to reconstruct a return value, or per-operation CPU detection was introduced.</p>
    <p>Kernel/driver XCHG paths retain UP/family-3 selection, ordinary-RAM/PTE/COW/cache checks and original cold restoration. Old and new exact driver identities are accepted; names, sizes and opcode guards are retained. KERNEL32's UP lock-prefix loader slot remains valid. SUB 1 + CMC reproduces DEC's AF and XADD(-1)'s CF. Imported-call rollback restores relocated IAT instructions.</p>
    <p class="limit">Experimental, offline only. No live boot, fresh install, hardware SMP, interrupt-delivery or wall-clock validation. Export/call replacements preserve the normal ABI and propagate operand faults; internal debug/fault PCs and scratch exception contexts may differ. The VM and previous ISO are preserved.</p>
    <h2>Artifacts / reproducción</h2><p><a href="offsets.csv">Offsets y bytes / offsets and bytes</a> · <a href="report.json">Manifest completo</a> · <a href="cas-decisions.json">CAS decisions</a> · <a href="imported-cas-review.json">Imported CAS review</a> · <a href="audit.json">Auditoría estática detallada (65 MB)</a></p>
    <pre>python audit_interlocked_v34.py
python build_interlocked_v34.py
python test_interlocked_v34.py
python build_kernel_exchange_v34.py
python build_driver_exchange_v34.py
python test_kernel_exchange_v34.py
python test_compatibility_v34.py
python build_interlocked_iso_v34.py
python report_interlocked_v34.py</pre>
    <p>La reconstrucción parte de los binarios exactos preservados y la ISO v33; no parte de una ISO arbitraria. Los scripts de creación de medios rechazan destinos finales ya existentes.</p>
    <h2>Hashes finales</h2><table><tr><th>Binario</th><th>SHA-256</th></tr>{binary_table}</table>
    <p>Referencias de contrato: <a href="https://learn.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-interlockedexchange">Microsoft InterlockedExchange</a>, <a href="https://learn.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-interlockedincrement">Microsoft InterlockedIncrement</a>, <a href="https://cdrdv2-public.intel.com/774492/325383-sdm-vol-2abcd.pdf">Intel instruction reference</a>.</p></html>'''
    (OUT/'notes.html').write_text(body,encoding='utf-8')
    files=['audit_interlocked_v34.py','build_interlocked_v34.py','test_interlocked_v34.py','build_kernel_exchange_v34.py','build_driver_exchange_v34.py','test_kernel_exchange_v34.py','test_compatibility_v34.py','build_interlocked_iso_v34.py','report_interlocked_v34.py','direct_386_backend.py','rewrite_blocks_386.py','dead_xadd_analysis.py','pe_append_386.py','test_direct_386_backend.py','test_advanced_386.py','test_kernel_386.py','test_user_native_atomics_v33.py','build_user_atomics_iso_v33.py','build_direct_iso_v31.py','build_v24_pci_iso.py']
    src=OUT/'sources';src.mkdir(exist_ok=True);hashes={}
    for name in files:shutil.copyfile(R/name,src/name);hashes[name]=d.sha((src/name).read_bytes())
    (OUT/'source-hashes.json').write_text(json.dumps(hashes,indent=2)+'\n')
    print('v34 native exchange variants 148; incremental/call additions 28; offline cases',data['test_cases'],'ISO',iso['sha256'],flush=True)
if __name__=='__main__':main()
