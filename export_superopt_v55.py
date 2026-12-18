"""JSON/CSV/Markdown evidence bundle, measured Pareto and explicit release gate."""
import csv,datetime,hashlib,json
from pathlib import Path
import superopt_ssa_v55 as s
R=s.v.R;O=s.O
def read(path):return json.loads(Path(path).read_text(encoding='utf-8'))
def link(label,path):return '['+label+'](<'+str(Path(path).resolve()).replace('\\','/')+'>)'
def main():
    catalog=read(O/'merged-catalog-revalidated.json');real=read(O/'real-catalog.json');inventory=read(O/'all-image-inventory.json');cost=read(O/'costs/results-revalidated.json')
    assert read(O/'proof-revalidation.json')['status']=='PASS'
    model=read(O/'model-tests.json');candidates=read(O/'candidate-tests.json');counts=read(O/'known-count-tests.json');regressions=read(O/'counterexample-regressions.json');legacy=read(O/'legacy-SSA.json')
    component=read(R/'reports/maxperf-v54/component.json');component_tests=read(R/'reports/maxperf-v54/component-tests.json');faults=read(R/'reports/maxperf-v54/fault-ROM/tests.json')
    liveness=read(O/'component-flag-liveness.json')
    assert liveness['source_sha256']==component['source_sha256']
    assert s.v.sha_file(liveness['query'])==liveness['sha256']
    reference=read(R/'optimization_policy_v55.json')['strict_reference'];assert s.v.sha_file(reference['ISO'])==reference['sha256'],'Active ISO changed'
    assert s.v.sha_file(component['path'])==component['sha256']
    for report in [model,candidates,counts,regressions,component_tests,faults,liveness]:assert report['status']=='PASS'
    retired_path=R/'documentation/maintenance-20261203/retired-validation-summary.json'
    retired=read(retired_path)
    assert retired['whole_function']['status']=='PASS'
    assert retired['RF']['status']=='PASS'
    windows=retired['windows'];control=retired['baseline_control']
    assert control['exact_original_hive_and_Winlogon_restored'] and control['source_clone_unchanged']
    flat=[]
    for window in catalog['windows']:
        old=window['original'];SSA=window.get('SSA',{})
        if not window['alternatives']:
            flat.append(dict(id=s.d.sha(old.encode())[:16],classification='SYNTHETIC_NO_PROVED_ALTERNATIVE',name=window['name'],original=old,new='',
                original_bytes=len(bytes.fromhex(old)),new_bytes=None,theoretical_bytes_saved=0,proof=None,reason='No alternative within this grammar/budget; not a proof of optimality',SSA=SSA))
        for a in window['alternatives']:
            assert a['proof']['proved'] and a['proof']['result']=='unsat' and a['proof']['precondition_satisfiable']
            flat.append(dict(id=s.d.sha((old+a['new']).encode())[:16],classification='SYNTHETIC_SMT_PROVED',name=window['name'],original=old,new=a['new'],
                original_bytes=len(bytes.fromhex(old)),new_bytes=a['bytes'],theoretical_bytes_saved=a['theoretical_bytes_saved'],proof=a['proof'],reason='',SSA=SSA,
                measurements=[{k:x[k] for k in ['cpu','cycles_saved','old_PIT_ticks','new_PIT_ticks','samples','executions_per_sample']} for x in cost['results'] if x['old']==old and x['new']==a['new']]))
    for row in real['sites']:
        flat.append(dict(id=s.d.sha((row['source_sha256']+str(row['rva'])).encode())[:16],classification='REAL_ROOTED_BOUNDED_RESEARCH',
            name=row['module']+'!'+hex(row['rva']),original=row['original'],new='',original_bytes=len(bytes.fromhex(row['original'])),new_bytes=None,
            theoretical_bytes_saved=0,SSA=row['SSA'],proof=None,reason='No promoted alternative; '+', '.join(row['outstanding']),
            source_sha256=row['source_sha256'],rva=row['rva'],tier=row['tier'],alternatives=row['alternatives']))
    fields=['id','classification','name','source_sha256','rva','tier','original_hex','new_hex','original_bytes','new_bytes','theoretical_bytes_saved','precondition','SMT_result','proof_query','rejection_reason','SSA_outputs','cycles_am386_dx40','cycles_dx2_66','cycles_dx4_100','cycles_am5x86_133','cycles_am5x86_160']
    cpus=['am386-dx40','intel-dx2-66','intel-dx4-100','amd-am5x86-133','amd-am5x86-160'];cycle_columns=fields[-5:]
    with (O/'catalog.csv').open('w',encoding='utf-8-sig',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=fields);writer.writeheader()
        for row in flat:
            proof=row.get('proof') or {};record={k:row.get(k,'') for k in ['id','classification','name','source_sha256','rva','tier','original_bytes','new_bytes','theoretical_bytes_saved']}
            record.update(original_hex='0x'+row['original'],new_hex='0x'+row['new'] if row['new'] else '',precondition=proof.get('precondition',''),SMT_result=proof.get('result',''),
                proof_query=proof.get('query',''),rejection_reason=row.get('reason',''),SSA_outputs=json.dumps(row.get('SSA',{}).get('outputs',{}),ensure_ascii=False))
            for cpu,column in zip(cpus,cycle_columns):record[column]=next((m['cycles_saved'] for m in row.get('measurements',[]) if m['cpu']==cpu),'')
            writer.writerow(record)
    with (O/'module-inventory.csv').open('w',encoding='utf-8-sig',newline='') as f:
        columns=['module','sha256','format']+['windows_'+str(n) for n in range(3,17)];writer=csv.DictWriter(f,fieldnames=columns);writer.writeheader()
        for module in inventory['modules']:writer.writerow(dict(module=module['module'],sha256=module['sha256'],format=module['format'],**{'windows_'+str(n):module['windows_by_length'].get(str(n),0) for n in range(3,17)}))
    with (O/'pareto.csv').open('w',encoding='utf-8-sig',newline='') as f:
        columns=['cpu','family','kind','bytes','model_cycles','hex','fastest','most_compact','Windows_selected'];writer=csv.DictWriter(f,fieldnames=columns);writer.writeheader()
        for group in cost['Pareto']:
            for point in group['front']:writer.writerow(dict(cpu=group['cpu'],family=group['family'],kind=point['kind'],bytes=point['bytes'],model_cycles=point['cycles'],hex='0x'+point['code'],
                fastest=point['code']==group['fastest']['code'],most_compact=point['code']==group['most_compact']['code'],Windows_selected=False))
    occupancy=dict(source_component=component['path'],source_sha256=component['sha256'],certified_free_ranges=component['code_free_ranges'],
        code_bytes_available=4,bytes_reused=0,file_bytes_saved=0,memory_reservations_saved=0,trampolines_eliminated=0,
        hypotheses=[
          dict(helper='386 BSWAP',status='NOT_ALLOCATED',reason='A flags-preserving helper exceeds4 bytes; even a flags-dead7-byte body plusRET does not fit.'),
          dict(helper='486 native BSWAP+RET',status='NOT_ALLOCATED',reason='Three bytes can fit, but no proven compatible trampoline/caller or measured call-overhead benefit is available; invalid on386.'),
          dict(helper='XADD discarded-result LOCK ADD+RET',status='NOT_ALLOCATED',reason='A register-ABI four-byte stub is only a size hypothesis. Actual call ABI, dead old-value proof, extra stack accesses, COW and concurrency must be justified; no such site is approved.'),
          dict(helper='CMPXCHG/CX8',status='NOT_ALLOCATED',reason='No weakening of LOCK, atomicity, unsupported386/486 opcodes or COW. The needed validated software path is not available in this four-byte pool.'),
          dict(helper='INVLPG',status='NOT_ALLOCATED',reason='The pool is Ring3 MSVCRT code. It cannot host a trusted Ring0 privileged helper; opcode availability/ABI and isolation remain mandatory.')],
        synthetic_savings_not_allocatable=True)
    s.v.dump(O/'occupancy-and-reuse.json',occupancy)
    gate=dict(status='RESEARCH_VALIDATED_RELEASE_BLOCKED',component_functional=component_tests['status'],actual_fault_recovery=faults['status'],
        independent486_debugger_and_RF=True,independent_crosscheck_scope='Historical result only; raw artifacts and runners retired at user request, see maintenance summary.',component_caller_flag_liveness=liveness['status'],model_tests=model['status'],candidate_tests=candidates['status'],
        per_CPU_PIT=cost['status'],target_Windows_installer_boot_desktop_apps_stability=False,
        native_Windows_probe=windows['status'],native_unmodified_baseline_control=control['status'],
        blocking_observation='The alternative WINNT.0 copy cannot load SYSTEM even after restoring the exact original hive and Winlogon, before the candidate DLL is loaded.',
        target386_486_baseline='Earlier WINNT.1 disposable tests did not reach their guest probe; no target OS validation or Windows performance comparison is claimed.',
        prolonged_stability_run=False,runtime_execution_frequency_profile_available=False,Windows_performance_improvement_demonstrated=False,
        strict_reference_preserved=True,active_ISO_sha256_verified=reference['sha256'],ISO_changes=0,production_promoted=False)
    s.v.dump(O/'release-gate.json',gate)
    profiles=[]
    timing54=read(R/'reports/maxperf-v54/costs/results.json')['results']
    for cpu in cpus:
        measured=[x for x in timing54 if x['cpu']==cpu];choose=bool(measured) and all(x['emulated_cycles_saved_per_call']>0 for x in measured)
        profiles.append(dict(cpu=cpu,activation='EXPLICIT_LAB_PROFILE_ONLY',component=component['path'] if choose else component['source'],
            component_sha256=component['sha256'] if choose else component['source_sha256'],maxperf_component_test_selected=choose,
            measured_component_cycles_saved=[x['emulated_cycles_saved_per_call'] for x in measured],
            prototype_Pareto=[x for x in cost['Pareto'] if x['cpu']==cpu],production_activation=False,
            reason='Concrete helper160MHz is unmeasured; retain original there despite separately measured arithmetic prototypes.' if not measured else 'Component tests/model costs pass; Windows system release gate still blocked.'))
    profiles.append(dict(cpu='native-higher-or-unknown',component=component['source'],component_sha256=component['source_sha256'],retain_original=True,production_activation=False))
    s.v.dump(O/'profiles.json',dict(status='LAB_ONLY_NOT_AN_INSTALLER',profiles=profiles,
        per_operation_CPU_selectors_added=0,automatic_CPU_detection_claimed=False,production_promoted=False))
    final=dict(status=gate['status'],generated_UTC=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        request_path=str(O/'REQUEST-v55.txt'),request_sha256=s.v.sha_file(O/'REQUEST-v55.txt'),policy=str(R/'optimization_policy_v55.json'),
        evidence=dict(inventory=str(O/'all-image-inventory.json'),real=str(O/'real-catalog.json'),legacy=str(O/'legacy-SSA.json'),
            model=str(O/'model-tests.json'),candidate_tests=str(O/'candidate-tests.json'),known_counts=str(O/'known-count-tests.json'),
            counterexamples=str(O/'counterexamples.jsonl'),regressions=str(O/'counterexample-regressions.json'),costs=str(O/'costs/results-revalidated.json'),proof_revalidation=str(O/'proof-revalidation.json'),
            retired_validation_summary=str(retired_path),component_flag_liveness=str(O/'component-flag-liveness.json'),occupancy=str(O/'occupancy-and-reuse.json'),release_gate=str(O/'release-gate.json')),
        rows=flat,measured_Pareto=cost['Pareto'],production_approved=0,ISO_changes=0)
    s.v.dump(O/'catalog-final.json',final)
    # Separate headings correspond to separately requested checks.
    lines=['# Superoptimización experimental55 — resultados',
      '', 'La búsqueda y los componentes de laboratorio están validados en su alcance indicado. **No hay promoción de sistema ni ISO nueva**: falta una base Windows instalada que complete el arranque y las pruebas de aplicaciones, estabilidad y rendimiento.',
      '', '## Alcance y búsqueda automática','',
      f'Inventario completo de {inventory["unique_images"]:,} imágenes ({inventory["formats"]}) y {inventory["decoded_instructions"]:,} instrucciones decodificadas linealmente. Se contaron ventanas de3 a16 instrucciones sin exigir LEA. Los datos/tablas decodificados siguen siendo descubrimientos, no código aprobado.',
      f'La fase conocida por CFG revisó {len(real["modules"])} variantes PE prioritarias y conservó {len(real["sites"])} ventanas modeladas. Hay {len(legacy["windows"])} ventanas SSA de los componentes16-bit DISPLAY/VGA.DRV y KERNEL; sus descriptores/alias y costes reales no se presuponen.',
      '', 'SSA reconstruye los256 bits de los ocho GPR, los flags y el resultado EDX:EAX de64 bits. La búsqueda combina enumeración por haz, programación dinámica de coeficientes, cadenas de suma/resta, factorización, desplazamientos, extensiones y ModR/M/SIB. Z3 verifica las alternativas; las muestras numéricas solo guían y filtran.',
      '', '## Presupuestos, precondiciones y caché','',
      'Hay presupuestos explícitos por ventana, familia y módulo en '+link('real-catalog.json',O/'real-catalog.json')+'. Se empieza por3–5, se amplía a6–8 y9–16 y se admiten cuerpos de bloques manejables de hasta32 instrucciones. Se conservan ejemplos de16 y22 instrucciones. No se declara un óptimo global ni una búsqueda exhaustiva fuera de esos límites.',
      'Cada precondición admitida es satisfacible. En esta fase los programas usan entrada arbitraria y prefijos originales comprobados; no se inventa liveness de registros ni rangos de entrada. La normalización/caché incluye los observables, el modo y las precondiciones. UNKNOWN/timeout nunca se acepta.',
      '', '## Verificación y regresiones','',
      f'Pasaron {model["independent_model_comparisons"]:,} comparaciones independientes del modelo; {candidates["generated_candidate_comparisons"]:,} comparaciones de alternativas emitidas y {candidates["concrete_search_terminal_checks"]:,} comprobaciones del filtro concreto. Otras {counts["independent_comparisons"]} verifican CL cuando sus cinco bits efectivos quedan demostrados por código, sin exigir innecesariamente cero en los bits superiores.',
      f'Hay {regressions["unique_SAT_witnesses_replayed"]} testigos SAT únicos conservados y reproducidos; {regressions["UNKNOWN_records_rejected"]} consultas UNKNOWN permanecen rechazadas. Se incluyen pérdidas de la mitad alta de MUL, registros parciales, signo/cero y bits de SHLD.',
      'La revisión final volvió a demostrar las 78 parejas emitidas y guardó sus consultas con nombres inmutables. Corrige 11 rutas anteriores cuyo archivo se había sobrescrito en otra ejecución; los informes previos se conservan como historial. '+link('Revalidación de pruebas',O/'proof-revalidation.json')+'.',
      'Los flags indefinidos se registran; una alternativa no pasa usando sus valores como constantes. Se conserva el observador original de flags o se requiere una prueba específica de liveness. Las transformaciones de memoria, pila o atomics sin modelo/prueba propios siguen bloqueadas.',
      'En el componente MSVCRT, el llamador real sobrescribe AF mediante ADD antes de consumirlo. Z3 demostró que todos los registros y flags posteriores son independientes del AF recibido; la lectura de pila anterior permanece idéntica. '+link('Prueba específica del llamador',O/'component-flag-liveness.json')+'.',
      '', '## Costes completos y frente de Pareto','',
      f'Se midieron {len(cost["results"])} pares/programas de laboratorio y {len(cost["Pareto"])} frentes por familia/CPU, con16 muestras y4.000 ejecuciones por muestra. Se comprobaron tanto EAX como EDX. El contador y el temporizador son independientes de los registros modificados.',
      'Son medidas del intérprete de86Box con PIT. Los ciclos base del manual son otra fuente; no se suman como sustituto de medir el bloque completo. No son tiempos de hardware físico ni una mejora global de Windows. Los totales contienen preparación común; las diferencias y los frentes usan los pares correspondientes.',
      '', '| Familia | Bytes original→alternativa | Am386 | DX2 | DX4 | Am5x86-133 | Am5x86-160 |','|---|---:|---:|---:|---:|---:|---:|']
    for family in dict.fromkeys(r['family'] for r in cost['results'] if r['family']!='CLOCK_CONTROL'):
        records=[r for r in cost['results'] if r['family']==family];record=records[0]
        gains=[max(r['cycles_saved'] for r in records if r['cpu']==cpu) for cpu in cpus]
        lines.append('| '+family+' | '+str(record['original_bytes'])+'→'+str(record['new_bytes'])+' | '+' | '.join(f'{x:.2f}' for x in gains)+' |')
    lines += ['', 'Los números positivos son ciclos emulados ahorrados. Si existen varias codificaciones, la tabla muestra el mayor ahorro medido; las coordenadas exactas de ciclos/bytes de cada alternativa están en '+link('pareto.csv',O/'pareto.csv')+'. Se mantienen la opción rápida y la compacta cuando difieren. No se selecciona una ganancia dentro de la resolución del PIT.',
      'El perfil Am5x86-160 está configurado como40×4 y su control de frecuencia pasó en el modelo. No se ha certificado un procesador físico a160MHz. Su componente concreto MSVCRT conserva el original mientras no tenga su medición específica.',
      '', '## Código real, memoria y espacio certificado','',
      'Las ventanas reales conservan hash, RVA, SSA, entradas conocidas, referencias/relocaciones y bloqueos pendientes. No se aprueba un sitio por su presencia en .text ni por una coincidencia lineal. No hay perfiles de frecuencia de ejecución dentro de Windows; la priorización gráfica y de multiplicaciones es estática.',
      'El componente MSVCRT54 aislado reduce49 instrucciones propias a47, remapea los saltos y libera cuatro bytes tras RET sin crecimiento, NOP o saltos añadidos. Pasó65.536 palabras de control en dos bases y compara la referencia original, la estricta y la compactada con todos los GPR/flags/pila al retorno. Es la variante exacta de WIN9XUPG; no se generaliza a los otros MSVCRT del sistema.',
      'Solo esos cuatro bytes están certificados como disponibles. No se han reutilizado, eliminado trampolines, reducido el tamaño del archivo ni reducido reservas de memoria. Los ahorros de ventanas sintéticas no son huecos asignables. '+link('El mapa y los rechazos de BSWAP/XADD/CMPXCHG/CX8/INVLPG',O/'occupancy-and-reuse.json')+' conserva ABI, privilegios y atomicidad como condiciones obligatorias.',
      '', '## Excepciones y depuración sobre el código nuevo','',
      'La referencia estricta conserva sus criterios. En máximo rendimiento se aceptan fronteras y trazas internas diferentes; sigue siendo obligatoria la recuperación funcional.',
      'Las ROM completas compararon el retorno tras TF, fallo repetido de búsqueda de instrucciones, fallo del bloque lejano, lectura del argumento de16 bits y RET de32 bits entre páginas en las cuatro CPU. Hubo un contraste independiente con QEMU486 de fallos, puntos de ejecución y RF/TF/DR6/DR7; sus scripts y artefactos se retiraron por petición del usuario. Es un resultado histórico, no una prueba nueva ni una dependencia operativa. No se exige identidad de la antigua traza TF/#DB.',
      'El motor Unicorn falló al reparar permisos de ejecución/datos incluso con la referencia original. Esas ejecuciones se descartaron como evidencia de fallos; la validación de recuperación usa los manejadores reales de las ROM. No se convierte una discrepancia del motor en PASS.',
      '', '## Concurrencia, COW, ABI y aislamiento','',
      'Las alternativas aritméticas verificadas trabajan solo en registros; no añaden acceso a memoria, atomics ni cambios de pila. La rutina MSVCRT mantiene la lectura original de argumento y RET, sin escrituras compartidas. Esto no certifica pruebas SMP de atomics que no se han transformado.',
      'Las sustituciones XADD/CMPXCHG y el intercambio rechazado por permisos/COW continúan bloqueados por sus propios requisitos. La nueva política de depuración no los exonera. El código Ring3 no se reutiliza como destino privilegiado de Ring0.',
      '', '## Instalación, arranque, escritorio, aplicaciones y estabilidad','',
      'No se ha acreditado instalación, escritorio, estabilidad prolongada ni rendimiento global en386/486. Las pruebas anteriores de WINNT.1 no alcanzaron su sonda. La copia alternativa WINNT.0 tampoco sirve como base: NTLDR indica que SYSTEM falta o está corrupto, incluso restaurando exactamente SYSTEM y WINLOGON del origen. El componente no se había cargado.',
      link('Resumen histórico del control de arranque retirado',retired_path)+'; '+link('estado de promoción',O/'release-gate.json')+'. Por la instrucción posterior de limpieza se conserva solo la ISO v43 y el disco más reciente de 86Box; las ISO anteriores se reconstruyen mediante el paquete de recuperación verificado. La SHA-256 de la ISO activa se volvió a comprobar: `'+reference['sha256']+'`.',
      '', '## Artefactos reutilizables','',
      '- '+link('Catálogo completo JSON',O/'catalog-final.json'),'- '+link('Catálogo CSV',O/'catalog.csv'),'- '+link('Frentes de Pareto CSV',O/'pareto.csv'),'- '+link('Inventario de módulos CSV',O/'module-inventory.csv'),'- '+link('Perfiles de laboratorio',O/'profiles.json'),'- '+link('Regresiones y consultas',O/'counterexample-regressions.json'),
      '', '## Evidencia anterior conservada','',
      'Las auditorías separadas de0x66, 0x67, LEA16/LEA32 y LEA→MOV siguen disponibles en '+link('operand-prefix-v48',R/'reports/operand-prefix-v48/inventory.json')+', '+link('address-prefix-v49',R/'reports/address-prefix-v49/inventory.json')+', '+link('LEA16',R/'reports/lea16-address-v50/templates.json')+', '+link('LEA32',R/'reports/lea32-address-v51/templates.json')+' y '+link('LEA→MOV',R/'reports/lea-mov-v52/sites.json')+'. No se generaliza la equivalencia modular de LEA a accesos de memoria.',
      '', 'Las tablas Intel80386 consultadas separan '+ '[LEA](https://pdos.csail.mit.edu/6.828/2018/readings/i386/LEA.htm)'+' y '+ '[MOV](https://pdos.csail.mit.edu/6.828/2018/readings/i386/MOV.htm)'+', y describen '+ '[MUL](https://pdos.csail.mit.edu/6.828/2018/readings/i386/MUL.htm)'+', '+ '[IMUL](https://pdos.csail.mit.edu/6.828/2018/readings/i386/IMUL.htm)'+', '+ '[SHLD](https://pdos.csail.mit.edu/6.828/2018/readings/i386/SHLD.htm)'+' y '+ '[SHRD](https://pdos.csail.mit.edu/6.828/2018/readings/i386/SHRD.htm)'+'. Son especificación/costes de manual, no mediciones físicas de las cinco CPU.','']
    (O/'RESULTADO-ES.md').write_text('\n'.join(lines),encoding='utf-8')
    print('EXPORTED',len(flat),'catalog rows;',len(cost['Pareto']),'Pareto fronts; release BLOCKED',flush=True)
if __name__=='__main__':main()
