"""Source-bound acceptance matrix; unknown obligations remain explicit."""
import csv
import inspect
import json
from pathlib import Path
import shutil
import hashlib
from perf_storage_v59 import R, sha, locked_read
from contracts_perf_v65 import can_dominate

OUT = R/'reports/performance-v65'
V64 = R/'reports/performance-v64/crypt-contracts'


def read(path): return json.loads(path.read_text())


def main():
    # Frozen historical evidence remains available, including the earlier model.
    historical = read(OUT/'contracts/library.json')
    assert sha(OUT/'sources/contracts_perf_v65-before-r2.py') == historical['scope_model_SHA256']
    import build_contract_library_perf_v65 as builder
    builder.O = OUT/'revision-r2'
    builder.O.mkdir(exist_ok=True)
    builder.main()
    library = read(OUT/'revision-r2/contracts/library.json')
    protected = []
    previous = read(V64/'verification.json')
    for row in previous['protected_media'] + previous['source_images']:
        path=Path(row['path'])
        with locked_read(path) as handle: digest=hashlib.file_digest(handle,'sha256').hexdigest()
        assert digest == row['SHA256'],str(path)
        protected.append(dict(path=str(path),SHA256=digest,bytes=path.stat().st_size))
    trials = [read(OUT/f'windows/b{t}/analysis-r2.json') for t in (1,2)]
    r2trials = [read(p) for p in sorted((OUT/'revision-r2/windows').glob('b*/analysis-r2.json'))]
    r3trials = [read(p) for p in sorted((OUT/'revision-r3/windows').glob('b*/analysis-r2.json'))]
    cpu_trials=[]
    for trial in [3,4,5,6,7,8]:
        case=R/f'reports/performance-v59/windows/v65r2-consumer-b{trial}'
        folder=OUT/f'revision-r2/windows/b{trial}'
        if not case.exists():continue
        profile=read(case/'profile-config.json') if (case/'profile-config.json').exists() else {}
        result=read(folder/'result.json') if (folder/'result.json').exists() else {}
        audit=read(folder/'analysis-r2.json') if (folder/'analysis-r2.json').exists() else None
        cpu_trials.append(dict(trial=trial,requested_profile=profile,
            classification=result.get('classification','PREPARING_OR_RUNNING'),
            private_fixture_audit=audit,CPU_cost_qualified=bool(audit and not audit['measurement_errors']),
            system_DLL_integrated=False))
    relocs = read(V64/'system-module-contracts-r3.json')
    rows=[]
    for candidate in library['alternatives']:
        simulation=next((s for s in relocs['sites'] if s['module']==candidate['module']
            and s['image_SHA256']==candidate['image_SHA256'] and s['RVA']==candidate['RVA']
            and s['proposal']['new']==candidate['new']),None)
        rows.append(dict(id=candidate['id'],module=candidate['module'],RVA=hex(candidate['RVA']),
            image_SHA256=candidate['image_SHA256'],old=candidate['old'],new=candidate['new'],
            original_bytes=candidate['original_bytes'],alternative_bytes=candidate['bytes'],
            exact_size=candidate['exact_size'],potential_bytes=candidate['potential_bytes'],
            semantic_group=candidate['group'],observed_UD_deliveries_v64=candidate['observed_UD_deliveries_v64'],
            dynamic_generation_verified=False,verified_completed_calls=None,
            measured_cycles_saved_per_operation=None,estimated_accumulated_cycles_saved=None,
            measured_accumulated_cycles_saved=None,local_normal_contract='CONDITIONAL_LOCAL_PROOF',
            transitive_contract='OPEN',offline_relocation_loads=len(simulation['rebase_tests']) if simulation else 0,
            real_loader_relocation='NOT_TESTED',functional_public_DLL='NOT_CERTIFIED',
            exception_observers='OPEN',ownership_lifetime='OPEN',
            CPU_Am386='PRIVATE_COPY_ONLY' if candidate['module']=='crypt32.dll' and candidate['RVA']==0xd56a
                and candidate['new']=='8d4e0cf0ff01' else 'UNMEASURED',
            CPU_DX2='UNMEASURED',CPU_DX4='UNMEASURED',CPU_Am5x86_133='UNMEASURED',CPU_Am5x86_160='UNMEASURED',
            certified_bytes=0,assigned_bytes=0,reused_bytes=0,
            negative_results='v64 SAT alias counterexamples; dropped EDI premises; relocation HIGHLOW controls; v65 damaged text and noisy measurements',
            open_obligations=sum(p not in library['composition']['closed'] for p in candidate['transitive_premises']),
            measured_private_fixture_reference='revision-r2/windows/b2/analysis-r2.json' if candidate['module']=='crypt32.dll' and candidate['RVA']==0xd56a and candidate['new']=='8d4e0cf0ff01' else None,
            integration_blockers='ownership/lifetime; stack/exception/indirect observers; real loader; stable comparable CPU costs',
            pareto_status='INCOMPARABLE_UNMEASURED',integration_approved=False))
    assert len(rows)==227
    with (OUT/'acceptance-matrix.csv').open('w',newline='',encoding='utf-8-sig') as stream:
        writer=csv.DictWriter(stream,fieldnames=list(rows[0]));writer.writeheader();writer.writerows(rows)
    (OUT/'acceptance-matrix.json').write_text(json.dumps(rows,indent=2))
    frontier=dict(scope='227 source-qualified system-DLL alternatives',
        measured_frontier=None,unknown_cost_alternatives_retained=[x['id'] for x in rows],
        longer_alternatives_retained=sum(x['alternative_bytes']>x['original_bytes'] for x in rows),
        dominated=[],private_fixture_costs_transferred_to_DLL=False,
        reason='No complete DLL consumer contract and no comparable source-qualified cost intervals for this catalog.')
    (OUT/'pareto.json').write_text(json.dumps(frontier,indent=2))
    # Distinct process launches can replay the identical deterministic workload.
    independent=dict(different_RAM_streams=sha(OUT/'windows/b1/guest-ram.bin')!=sha(OUT/'windows/b2/guest-ram.bin'),
        identical_recovered_measurement_rows=trials[0]['row_stream_SHA256']==trials[1]['row_stream_SHA256'],
        different_86box_launch_logs=sha(OUT/'windows/b1/86box.log')!=sha(OUT/'windows/b2/86box.log'),
        statistical_independence_certified=False,confidence_interval_from_duplicate_rows=None)
    priorities=[dict(module=m,RVA=hex(rv),historical_UD_deliveries=n,verified_completed_calls=None,
                     historical_image_generations_certified=False)
        for m,rv,n in [('crypt32.dll',0xd56a,4695),('rpcrt4.dll',0x18527,1209),
                      ('rpcrt4.dll',0xd299,1044),('advapi32.dll',0x18cad,484),('rpcrt4.dll',0x1d8fb,155)]]
    proof=read(OUT/'consumers/proofs.json');tests=read(OUT/'verification-tests-r2.json')
    verification=dict(protected_media=protected[:2],source_images=protected[2:],tests=tests,
        v64_relocation_simulated_loads=sum(len(s['rebase_tests']) for s in relocs['sites']),
        v64_relocation_negative_controls=sum(bool(s.get('negative_control_unremoved_HIGHLOW',{}).get('corruption_detected')) for s in relocs['sites']),
        v65_consumer_proofs=dict(UNSAT=sum(x['result']=='unsat' for x in proof['queries']),
                                 SAT=sum(x['result']=='sat' for x in proof['queries'])),
        old_evidence_retained=True,checkpoint_attached_to_new_guest=False,
        system_DLLs_integrated=0,certified_bytes=0,assigned_bytes=0,reused_bytes=0,
        production_promoted=False)
    (OUT/'verification-r2.json').write_text(json.dumps(verification,indent=2))
    summary=dict(status='RESEARCH_PARTIAL_INTEGRATION_BLOCKED',counts=library['counts'],
        trials=trials,revised_trials=r2trials,transient_context_trials=r3trials,CPU_trials=cpu_trials,deterministic_replays=independent,
        hot_priorities=priorities,verification=verification,
        requested_work=[
            dict(item=1,status='OPEN',finding='Concrete internal caller recovered; borrowed object, parent lifetime and callee EDI summaries remain conditional.'),
            dict(item=2,status='IMPLEMENTED',finding='227 alternatives / 36 sites / 12 modules / 5 semantic groups; source-bound dependency composition and SCCs; no foreign certificates.'),
            dict(item=3,status='PARTIAL',finding='Owned fixture completions match entry and common epilogue counts; historical five-site generations remain unproved.'),
            dict(item=4,status='PARTIAL',finding='Existing Windows cases recovered; revised read-fault recovery and high-priority fixture prepared separately.'),
            dict(item=5,status='PARTIAL',finding='Am386 Ring3 full-path A/A ABBA BAAB; deterministic repeated rows and guest I/O damage block global qualification; other CPUs unmeasured.'),
            dict(item=6,status='IMPLEMENTED',finding='All 227 variants retained; exact encoding, references and costs remain independent.'),
            dict(item=7,status='PARTIAL',finding='108 simulated loads and 35 HIGHLOW negative controls retained; real loader tests pending a complete contract.'),
            dict(item=8,status='OPEN',finding='Kernel/KERNEL32, 21 flag contexts, XCHG and arithmetic lines retained without importing unrelated costs.'),
            dict(item=9,status='IMPLEMENTED',finding='CSV/JSON acceptance matrix and explicit incomparable Pareto set; no invented dominance.'),
            dict(item=10,status='BLOCKED_BY_CONTRACTS',finding='No system DLL integration or new ISO; required ownership, exception/debug, stability and CPU costs remain open.')])
    (OUT/'summary-r2.json').write_text(json.dumps(summary,indent=2))
    lines=['# Windows 2000 Performance v65 — continuación verificada','',
        'Investigación parcial. No hay nueva ISO ni DLL del sistema integrada. Strict, la ISO v43 y el checkpoint v62 conservan sus hashes completos. Las obligaciones pendientes impiden promover el candidato.','',
        '## 1. Contrato de CRYPT32','',
        'El candidato RVA `0xD56A` conserva seis bytes. El CFG del consumidor `0x2BCE3` encuentra una asignación que domina `0x2BE16`, pero dos llamadas intermedias requieren resúmenes completos de EDI. El objeto prestado y el puntero de almacén padre tienen obligaciones independientes de propiedad y vida. No se cierra la exportación pública por dominancia de una asignación interna.','',
        'Las siete consultas de consumidores reproducidas dan tres UNSAT bajo precondiciones y cuatro SAT de controles negativos. Se conservan las cinco UNSAT, tres SAT y 2.048 comparaciones CPL3 de v64. Las comparaciones Unicorn no acreditan el manejador #UD de Windows.','',
        '## 2. Biblioteca reutilizable de contratos','',
        '227 alternativas, 36 sitios, doce módulos y cinco grupos semánticos. La composición mantiene abiertas las premisas ausentes y los ciclos sin invariantes. Se comparte metodología de XP/NT4, sin trasladar offsets, permisos, certificados ni costes. La revisión de Pareto rechaza también intervalos no finitos, negativos e identidades de contrato ausentes.','',
        '## 3. Frecuencia dinámica','',
        '| Sitio | Entregas #UD históricas | Llamadas históricas completadas |',
        '|---|---:|---|']
    for p in priorities:lines.append(f"| {p['module']} {p['RVA']} | {p['historical_UD_deliveries']} | Sin certificar |")
    lines += ['',f"Cada ensayo privado original registra {trials[0]['completed']['completed_A']:,} operaciones A y {trials[0]['completed']['completed_B']:,} B completadas por la aplicación; los contadores de entrada y epílogo coinciden en {trials[0]['completed']['observed_common_epilogues']:,}. El epílogo observado no es una pareja individual de CALL/RET. Los conteos se acotan a la copia y al CR3 identificado, sin atribuirlos a CRYPT32 del sistema.",'',
        '## 4. Validación dentro de Windows 2000','',
        'Los ensayos existentes alcanzan cero fallos de la fixture: límites aritméticos y ambas ramas, dos hilos, COW de la asignación privada, lectura cruzada de página, guarda de datos, breakpoint de ejecución en la entrada y denegación de escritura en memoria de solo lectura. No prueban todos los observadores de excepción o depuración ni linealización SMP.','',
        'Los archivos de texto de ambos ensayos originales están dañados: solo 87 de las 108 filas son legibles completas. Las 108 filas se recuperan de RAM y PAGEFILE con identidad de proceso, código y constantes; las 87 filas legibles coinciden. Esto permite estudiar las mediciones, pero no aprobar la ruta de E/S ni estabilidad. Se conservan los archivos dañados sin corregirlos.','',
        'La revisión r2 se construye en una ruta independiente: prioridad alta, escritura write-through y dos fallos de lectura posteriores al incremento, con reparación mediante VirtualProtect de páginas privadas y reintento de la instrucción común. No cambia protecciones del sistema. Su estado real de ejecución consta en `revision-r2/windows`.','',
        '## 5. Ahorro observado del camino completo en Ring 3','',
        'Mismo llamador, alineación y cargas dentro de cada ensayo. Nueve controles A/A y dieciocho grupos ABBA/BAAB por arranque; PIT/QPC a 1.193.182 Hz. Los costes incluyen el consumidor completo y perturbaciones del sistema. No se identifica por separado preparación, CALL/RET, #UD y operación atómica.','',
        '| Operaciones por slot | Mediana A−B observada | Supera ruido A/A en todas las parejas |',
        '|---:|---:|---|']
    for level in trials[0]['per_level']:
        value=level['median_observed_elapsed_saving_ns']
        lines.append(f"| {level['operations_per_slot']} | {value/1000:.3f} µs/op | {'Sí, solo ese lote' if level['exceeds_AA_noise_in_every_pair'] else 'No'} |")
    lines += ['',
        'Los dos arranques originales tienen RAM y registros de lanzamiento distintos, pero las 108 filas temporales son idénticas: son repeticiones deterministas del mismo estado inicial, no dos muestras estadísticas independientes. No se calcula un intervalo de confianza duplicando esas filas. No hay porcentaje de aceleración de Windows ni ciclos exclusivos de CPU certificados.','',
        'DX2-66, DX4-100 y Am5x86-133/160 siguen sin mediciones de este consumidor dentro de Windows. No se trasladan cifras CPL0, ROM, NT4 o XCHG a estas columnas. El perfil 160 MHz no certifica hardware físico.','',
        '## 6. Consolidación de las 227 alternativas','',
        'Se mantienen todas las variantes, incluidas las más largas, sus bytes y SHA-256, la asociación al sitio y los grupos semánticos. `acceptance-matrix.csv` y `.json` separan bytes potenciales, certificados, asignados y reutilizados. Los tres últimos permanecen en cero.','',
        '## 7. Reubicaciones','',
        f"Se conservan y verifican {verification['v64_relocation_simulated_loads']} cargas simuladas y {verification['v64_relocation_negative_controls']} controles HIGHLOW negativos. La matriz solo atribuye una simulación a la codificación exacta que la obtuvo. No se confunde simulación PE con el cargador real ni se emiten DLL del sistema con contratos pendientes.",'',
        '## 8. Líneas anteriores','',
        'Se mantienen NTOSKRNL `0x53DCD` (47.184 entregas #UD históricas), los dos sitios KERNEL32, los 21 contextos SSA, XCHG de cuatro/cinco/seis bytes, guardados de flags, booleanas y productos constantes. Son líneas abiertas: este lote no genera certificados ni costes nuevos para ellas. Sus evidencias anteriores no se eliminan.','',
        '## 9. Matriz de aceptación y Pareto','',
        'La matriz contiene las 227 alternativas con frecuencia, tamaños, obligaciones, simulación, CPU, negativos y bloqueo. El conjunto medido de Pareto de las DLL queda sin determinar: los costes y contratos completos son desconocidos. `pareto.json` retiene las 227 opciones como incomparables y no declara dominancia por tamaño solamente.','',
        '## 10. Integración experimental','',
        'Bloqueada por propiedad/vida, observadores de pila y excepciones, depuración intermedia, estabilidad de E/S, cargador real y medidas comparables por CPU. La fixture privada permite avanzar sin sustituir DLL originales. Cero integración de DLL del sistema y cero promoción de ISO.','',
        '## Comprobaciones y reproducción','',
        f"Regresiones: {tests['tests']} ejecutadas, {tests['failures']} fallos y {tests['errors']} errores. Registro completo: `verification-tests-r2.txt`. Identidades de medios y fuentes: `verification-r2.json`.",'',
        'Desde la raíz del proyecto:','',
        '```powershell','python recover_fixture_evidence_perf_v65.py 1','python recover_fixture_evidence_perf_v65.py 2',
        'python analyze_contracts_perf_v65_r2.py 1','python analyze_contracts_perf_v65_r2.py 2',
        'python -m unittest test_contracts_perf_v65 test_crypt_contracts_perf_v64 test_perf_v64 -v',
        'python consolidate_contracts_perf_v65.py','```','',
        'Los preparadores y lanzadores crean rutas nuevas y no son idempotentes; no se deben repetir sobre un caso existente. La guía de recuperación de medios v62 sigue vigente.']
    if r2trials:
        lines += ['','## Resultado observado de la revisión r2','']
        for trial in r2trials:
            lines.append(f"Ensayo b{trial['trial']} ({trial['actual_CPU']['family']}, {trial['actual_CPU']['hz']} Hz): fixture PASS en RAM={trial['functional_fixture_checks_observed_PASS']}; "
                f"reparación/reintento de los cuatro casos={trial['transparent_read_fault_recovery_cases_PASS']}; "
                f"integridad del texto={trial['log_file_integrity_qualified']}; "
                f"errores de admisión={trial['measurement_errors']}. Las mejoras de esta revisión se acotan a su perfil de prioridad y no se mezclan con las anteriores.")
            lines += ['', '| Operaciones por slot | Mediana A−B observada | Todas las parejas superan A/A |',
                      '|---:|---:|---|']
            for level in trial['per_level']:
                elapsed=level['median_observed_elapsed_saving_ns']
                lines.append(f"| {level['operations_per_slot']} | {elapsed/1000:.3f} µs/op | {'Sí' if level['exceeds_AA_noise_in_every_pair'] else 'No'} |")
            lines.append('')
    if r3trials:
        lines += ['','## Recuperación real con diferencias temporales de EAX y CF','',
            'La revisión r3 fuerza EAX=`0x13579BDF`, CF=1 y contador inicial `0x7FFFFFFF`. Se reparan páginas privadas mediante el API normal y se reintentan MOV/TEST; el manejador no toma decisiones funcionales basadas en EAX/CF. Los cuatro casos terminan con contador `0x80000000`, sin doble incremento.','',
            '| Variante | Fallo | EAX observado | CF | Contador final |',
            '|---|---|---|---:|---|']
        for trial in r3trials:
            for case in trial['recovery_cases']:
                lines.append(f"| {'A original' if case['variant']==0 else 'B nativa'} | {'MOV común' if case['mode']==1 else 'TEST común'} | `0x{case['eax']:08X}` | {case['flags']&1} | `0x{case['counter']:08X}` |")
        lines += ['', 'Esto demuestra convergencia para el consumidor y el manejador privados ensayados. No cierra otros manejadores SEH/APC, inspecciones asíncronas, alias de pila ni todas las entradas de la DLL. El daño del archivo de registro persiste; el resultado se confirma con código `.text`, constantes `.rdata`, contador de fallos y marcador final recuperados de RAM.']
    if cpu_trials:
        lines += ['', '## Ensayos por procesador y bloqueo de firmware','',
            '| Caso | Perfil solicitado | Estado observado |', '|---|---|---|']
        for case in cpu_trials:
            lines.append(f"| b{case['trial']} | {case['requested_profile'].get('profile','Preparando')} | {case['classification']} |")
        lines += ['', 'La captura SVGA de DX4 vinculada al ejecutable exacto muestra CPU DX4-S a 100 MHz, 128 MiB y todos los discos como None: DISK BOOT FAILURE. Los primeros timeouts son fallos de preparación de la plataforma, no medidas de Windows. Las copias posteriores registran por separado la geometría CMOS 4390/16/63 y sus hashes. La aceptación de esa geometría y el arranque deben observarse antes de admitir costes.']
    lines += ['', '## Resultados negativos conservados','',
        'El timeout UNKNOWN de una repetición Z3 permanece en `verification-tests-r2-timeout-1.txt`; no se convirtió en UNSAT. La repetición aislada y las regresiones posteriores se registran separadamente. Los logs dañados, las capturas y los controles SAT/HIGHLOW se mantienen. El análisis CAS confirma dos FAT iguales y ninguna referencia cruzada a los clústeres del log; no identifica todavía al escritor o a la ruta de caché/almacenamiento responsable.']
    (OUT/'RESULTADO-ES.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    (OUT/'RESULTADO-ES.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    sources=OUT/'sources-r2';sources.mkdir(exist_ok=True)
    archive=sources/'by-SHA256';archive.mkdir(exist_ok=True)
    for prior in sources.iterdir():
        if prior.is_file() and prior.name!='manifest.json':
            destination=archive/(sha(prior)+prior.suffix)
            if not destination.exists():shutil.copyfile(prior,destination)
    names=['contracts_perf_v65.py','analyze_contracts_perf_v65_r2.py','test_contracts_perf_v65.py',
           'prepare_contracts_perf_v65_r2.py','guest_contracts_perf_v65_r2.c',
           'run_contracts_perf_v65_r2.py','recover_fixture_evidence_perf_v65_r2.py',
           'consolidate_contracts_perf_v65.py','consumer_fragments_v65.h',
           'recover_fixture_evidence_perf_v65.py','prepare_contracts_perf_v65_r3.py',
           'guest_contracts_perf_v65_r3.c','run_contracts_perf_v65_r3.py',
           'recover_fixture_evidence_perf_v65_r3.py','audit_guest_log_perf_v65.py',
           'inspect_private_video_perf_v65.py','run_cpu_matrix_contracts_perf_v65.py']
    for name in names:shutil.copyfile(R/name,sources/name)
    manifest={name:sha(sources/name) for name in names}
    (sources/'manifest.json').write_text(json.dumps(manifest,indent=2))
    print('V65_CONSOLIDATED',len(rows),'protected streams',len(protected),
          'simulated loads',verification['v64_relocation_simulated_loads'],
          'negative controls',verification['v64_relocation_negative_controls'],'r2 trials',len(r2trials),flush=True)


if __name__=='__main__':main()
