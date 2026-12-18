"""Publish measured research, site coordinates and explicit non-promotion gates."""
import collections,csv,hashlib,json,statistics
from pathlib import Path
R=Path(__file__).resolve().parent;O=R/'reports/constant-fold-v56'
def read(path):return json.loads(Path(path).read_text(encoding='utf-8'))
def dump(path,data):Path(path).write_text(json.dumps(data,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def table(path,rows):
    with Path(path).open('w',newline='',encoding='utf-8-sig') as stream:
        writer=csv.DictWriter(stream,fieldnames=list(rows[0]));writer.writeheader();writer.writerows(rows)
def nondominated(points,tolerance):
    return [a for a in points if not any(b['bytes']<=a['bytes'] and b['cycles']<=a['cycles']+tolerance and
        (b['bytes']<a['bytes'] or b['cycles']<a['cycles']-tolerance) for b in points if b is not a)]

def main():
    targets=read(O/'target-proofs.json');maincost=read(O/'costs/results.json');extra=read(O/'extra-costs-00/results.json')
    allrows=maincost['results']+extra['results'];measurements=[r for r in allrows if r['family']!='CLOCK_CONTROL']
    assert len(allrows)==100 and len(measurements)==90
    cpus=list(dict.fromkeys(r['cpu'] for r in measurements));windows={w['name']:w for w in targets['windows']}
    family=lambda r:'constant-MUL-129-user15' if r['family']=='automatic-constant129' else r['family']
    fronts=[];csvrows=[]
    for cpu in cpus:
        for name in windows:
            measured=[r for r in measurements if r['cpu']==cpu and family(r)==name];base=measured[0];tol=max(r['two_tick_resolution'] for r in measured)
            points=[dict(kind='original',bytes=base['original_bytes'],cycles=base['old_block_cycles'],hex=base['old'],paired_cycles_saved=0)]
            points.extend(dict(kind='candidate',bytes=r['new_bytes'],cycles=base['old_block_cycles']-r['cycles_saved'],hex=r['new'],
                paired_cycles_saved=r['cycles_saved'],proof_query=r['proof']['query'],construction=r['construction']) for r in measured)
            diagnostic=name.startswith('constant-MUL')
            fronts.append(dict(cpu=cpu,family=name,tolerance_cycles=tol,front=nondominated(points,tol),
                fastest=min(points,key=lambda p:p['cycles']),most_compact=min(points,key=lambda p:(p['bytes'],p['cycles'])),
                hardware_diagnostic_replacement_forbidden=diagnostic,production_promoted=False))
    for row in measurements:
        name=family(row);site=windows[name]['source_sites'];csvrows.append(dict(cpu=row['cpu'],family=name,construction=row['construction'],
            sites='; '.join(s['module']+'@'+hex(s['rva']) for s in site),original_hex=row['old'],alternative_hex=row['new'],
            old_bytes=row['original_bytes'],new_bytes=row['new_bytes'],cycles_saved=row['cycles_saved'],resolution_cycles=row['two_tick_resolution'],
            proof=row['proof']['result'],proof_query=row['proof']['query'],raw_PIT=row['raw_result'],raw_sha256=row['raw_result_sha256'],
            disposition='REJECT_HARDWARE_DIAGNOSTIC' if name.startswith('constant-MUL') else 'LAB_ONLY_LAYOUT_ENTRIES_EXCEPTIONS_WINDOWS_PENDING'))
    table(O/'catalog.csv',csvrows)
    table(O/'pareto.csv',[dict(cpu=g['cpu'],family=g['family'],kind=p['kind'],bytes=p['bytes'],normalized_measured_cycles=p['cycles'],
        cycles_saved=p['paired_cycles_saved'],hex=p['hex'],diagnostic_forbidden=g['hardware_diagnostic_replacement_forbidden']) for g in fronts for p in g['front']])
    dump(O/'pareto.json',dict(status='PASS_MEASURED_LAB_FRONTS',fronts=fronts,raw_fronts_retained=25,combined_fronts=len(fronts),
        method='Normalize each paired saving to its family original; retain ties within two PIT ticks. Costs include common instrumentation.',
        frequencies_measured=False,production_promoted=False))
    variants={name:read(O/'compact'/name/'component.json') for name in ['byte-compares','inline-tails']}
    costs={name:read(O/'compact'/name/'costs/results.json') for name in variants}
    import constant_fold_v56 as f
    original=variants['inline-tails'];pe=f.d.pefile.PE(original['source'])
    owned=[next(f.d.MD.disasm(pe.get_data(int(at,16),15),int(at,16))) for at in original['original_to_new_RVA']]
    assert len(owned)==49
    footprint=sum(i.size for i in owned)
    assert all(sum(len(bytes.fromhex(i['bytes'])) for i in row['instructions'])==footprint-row['function_code_bytes_recovered'] for row in variants.values())
    assert footprint>36
    cfronts=[]
    for reference in costs['byte-compares']['results']:
        cpu=reference['cpu'];word=reference['control_word']
        # Both experiments use the exact same strict-v47 helper. Compare paired deltas,
        # never independent absolute host run times. PIT resolution is conservative.
        speed={'am386-dx40':40000000,'intel-dx2-66':66666666,'intel-dx4-100':100000000,'amd-am5x86-133':133333333,'amd-am5x86-160':160000000}[cpu]
        tol=2*speed/(1193182*4000)
        points=[dict(variant='strict-v47',bytes=footprint,cycles=0,cycles_saved=0)]
        for name,report in costs.items():
            row=next(r for r in report['results'] if r['cpu']==cpu and r['control_word']==word)
            saved=row['emulated_cycles_saved_per_call'];points.append(dict(variant=name,bytes=footprint-variants[name]['function_code_bytes_recovered'],cycles=-saved,cycles_saved=saved))
        cfronts.append(dict(cpu=cpu,control_word=word,front=nondominated(points,tol),all_points=points,tolerance_cycles=tol))
    dump(O/'component-pareto.json',dict(status='PASS',fronts=cfronts,reference='Strict-v47 paired full helper calls',
        size_metric='Live instruction bytes in the owned helper, not file length or allocated memory',
        original_live_bytes=footprint,frequency_weighted_selection=False,production_promoted=False))
    table(O/'component-pareto.csv',[dict(cpu=g['cpu'],control_word=g['control_word'],variant=p['variant'],live_code_bytes=p['bytes'],
        paired_cycles_saved=p['cycles_saved']) for g in cfronts for p in g['front']])
    cross=read(O/'cross-project-transfer.json');pilots=[]
    for project in cross['projects']:
        folder=Path(project['directory']);validation=read(folder/'validation.json');assert validation['status']=='PASS' and validation['proofs']==37
        for source in project['sources']:assert sha(source['path'])==source['sha256']
        for proof in validation['results']:
            query=Path(proof['query']);query=query if query.is_absolute() else folder.parent.parent/query
            assert sha(query)==proof['sha256']
        project['validation']=dict(path=str(folder/'validation.json'),sha256=sha(folder/'validation.json'),status='PASS',proofs=37,UNSAT=35,permanent_counterexamples=2)
        note='\nLas constantes de descubrimiento deben invalidarse si su definición depende de una reubicación PE o de un fixup NE. En TOOLHELP, MOV AH,0 es modificado por el cargador mediante KERNEL ordinal114; no es un cero ejecutable. La certificación v56 está en el proyecto de origen.\n'
        doc=folder/'METHODS-ES.md';text=doc.read_text(encoding='utf-8')
        if note.strip() not in text:doc.write_text(text+note,encoding='utf-8')
        if (folder/'native-pilot.json').exists():
            pilot=read(folder/'native-pilot.json');assert pilot['status']=='PASS_READ_ONLY_DISCOVERY'
            pilots.append(dict(project=project['project'],path=str(folder/'native-pilot.json'),sha256=sha(folder/'native-pilot.json'),
                rooted_instructions=pilot['rooted_instructions'],constant_discoveries=len(pilot['constant_candidates']),all_entry_closure=False,
                disposition='DISCOVERY_ONLY; CPU reliability probes must remain executable'))
    assert len(cross['projects'])==11 and len(pilots)==4
    cross.update(status='PASS_METHODS_TRANSFERRED_NO_PATCH_PROMOTION',local_method_checks=407,UNSAT=385,permanent_SAT_regressions=22,native_pilots=pilots)
    dump(O/'cross-project-transfer.json',cross)
    spill_cost=read(O/'twice28-with-spill-costs/results.json');assert spill_cost['status']=='PASS'
    spill_rows=[r for r in spill_cost['results'] if r['family']!='CLOCK_CONTROL'];assert len(spill_rows)==20
    table(O/'twice28-with-spill.csv',[dict(cpu=r['cpu'],original_hex=r['old'],alternative_hex=r['new'],
        original_source_bytes=r['source_window_bytes'],alternative_source_bytes=r['alternative_source_window_bytes'],
        common_fixture_bytes=r['common_fixture_wrapper_bytes'],cycles_saved=r['cycles_saved'],actual_final_spill=r['actual_final_spill'],
        raw_PIT=r['raw_result'],raw_sha256=r['raw_result_sha256']) for r in spill_rows])
    corpus=read(O/'corpus.json');cert=read(O/'certified-corpus.json');legacy=read(O/'legacy-fixup-certification.json')
    catalog=dict(revision=56,status='RESEARCH_VALIDATED_NOT_PROMOTED',date_local='2026-12-03',timezone='America/Caracas',
        exact_sites=targets['kernel_fold'],target_windows=targets['windows'],measurements=measurements,Pareto=fronts,
        complete_twice28_with_spill=spill_cost,
        PE_summary=dict(source_dispositions=corpus['module_count'],readable=corpus['module_count']-len(corpus['source_exclusions']),
            source_exclusions=corpus['source_exclusions'],MUL_IMUL_totals=corpus['MUL_IMUL_totals'],raw_constants=35,relocation_safe_known_CFG_constants=34,
            hardware_diagnostics_rejected=4,other_constants_pending=30,full_flags_proofs=4,production_approved=0),
        PE_candidates=cert['constant_candidates'],NE_certification=legacy,components=variants,atomic_reuse=read(O/'atomic-space-reuse.json'),
        transfer_summary=dict(projects=11,method_checks=407,native_pilots=pilots),production_promoted=False,ISO_changes=0)
    dump(O/'catalog-final.json',catalog)
    gates=dict(status='EXPERIMENTAL_NOT_PROMOTED',arithmetic_proofs='PASS_WITH_EXPLICIT_PRECONDITIONS',component_tests='PASS_SCOPED',
        five_CPU_PIT='PASS_EMULATOR_MODELS_ONLY',full_source_coverage=False,all_entry_and_relocation_closure=False,
        hardware_diagnostic_folding='FORBIDDEN',placed_arithmetic_candidates=False,Windows_memory_manager_COW_concurrency=False,
        installation_boot_desktop_apps_long_term_stability=False,physical_486_execution_breakpoint_certification=False,
        measured_Windows_speedup=False,profile160='EXPERIMENTAL_86BOX_CLOCK_CALIBRATED_NOT_PHYSICAL',
        strict_reference_preserved=True,active_ISO_preserved=True,test_disk_not_mounted=True,QEMU_used=False,
        code_bytes_available_best_variant=36,bytes_reused_for_atomics=0,XADD_CMPXCHG_trampolines_eliminated=0,file_bytes_saved=0,memory_reservations_saved=0,
        source_exclusion=corpus['source_exclusions'],production_promoted=False,ISO_changes=0)
    dump(O/'release-gate.json',gates)
    lines=['# Investigación v56: constantes, productos y compactación','',
        'Resultado: pruebas aritméticas y de componentes completadas; ninguna modificación promovida al parche ni a la ISO. La política v55 y la referencia estricta siguen vigentes. Fecha local: 3 de diciembre de 2026.',
        '', '## Propuesta de 15 bytes y entradas interiores','',
        'NTOSKRNL.EXE RVA **0x153941** y NTKRNLMP.EXE RVA **0x158E75** contienen el mismo original `b981000000b800a01704f7e183fa02`. La alternativa es `b981000000b800a0e70f8d518139d2`: MOV ECX,81h; MOV EAX,0FE7A000h; LEA EDX,[ECX-127]; CMP EDX,EDX.',
        '', 'Z3: **UNSAT** para cualquier estado inicial de los ocho GPR completos. Ambas terminan con ECX=81h, EAX=0FE7A000h, EDX=2; los demás registros quedan iguales. CF=0, PF=1, AF=0, ZF=1, SF=0, OF=0; los demás bits de EFLAGS se conservan. El producto original completo es 000000020FE7A000h. No se equiparan flags indefinidos intermedios de MUL: el CMP final los define.',
        '', 'En **0x153946** y **0x158E7A**, la equivalencia con ECX libre es **SAT**: por ejemplo ECX=0 da un producto cero en el original. Z3 demuestra que **ECX=81h es necesario y suficiente** para la equivalencia completa de esos sufijos. En el CFG conocido, MOV ECX,81h domina esa entrada y solo aparece su caída secuencial; las entradas indirectas generadas no están cerradas globalmente. El CMP original empieza en +12 y el nuevo en +13: cambiar el tamaño total no es el único requisito de colocación.',
        '', '**Rechazo funcional por propósito:** el llamador repite esta multiplicación 65.536 veces para observar problemas del multiplicador durante la identificación de CPU. El plegado elimina la operación diagnosticada. La inyección experimental de un resultado incorrecto hace que el original señale fallo y la versión plegada lo oculte; no se presenta como un contraejemplo de la ISA normal. La finalidad coincide con el [análisis de detección anterior a CPUID de Geoff Chappell](https://geoffchappell.com/studies/windows/km/cpu/precpuid.htm). Se conserva el diagnóstico en los cuatro núcleos identificados.',
        '', 'Evidencia: [pruebas Z3 y bytes](target-proofs.json), [entradas, referencias y prueba diagnóstica](entry-and-diagnostic-tests.json), [regresiones SAT/UNKNOWN](counterexample-regressions.json).',
        '', '## Búsqueda global de constantes y productos de anchura doble','',
        'Se consideraron 3.209 fuentes PE: **3.208 legibles** y una exclusión explícita, fxusbase.sys, cuyo contenido no pudo leerse ni recuperarse de la copia local. En sus CFG conocidos se examinaron **21.361 IMUL y 1.866 MUL**. No se confunden bytes desensamblados linealmente con entradas ejecutables. No se usó una cuota de ventanas para omitir multiplicaciones.',
        '', 'La propagación conservadora de bits conocidos y valores usa un punto fijo del CFG, uniones de predecesores y versiones simbólicas SSA para las pruebas de ventanas. Modela productos 8→16, 16→32 y 32→64, registros parciales, extensión de signo/cero, desbordamiento modular, LOOP y los cinco bits efectivos del conteo de desplazamientos. Llamadas y escrituras desconocidas descartan hechos. No supone que las mitades altas sean cero. Las secciones añadidas .386 requieren sus propios manifiestos de entradas y no se incluyen en esta cobertura del código de origen.',
        '', 'Las 35 coincidencias iniciales bajan a **34** al invalidar definiciones afectadas por reubicaciones HIGHLOW; se rechaza la de streams.sys. Cuatro permiten una prueba completa de registros/flags y son los diagnósticos protegidos. Las otras 30 —principalmente productos por cero en MFC/Exchange, IMAGEHLP y SETUPAPI— siguen pendientes de liveness de flags, memoria, caminos alcanzables y cierre de entradas; no se ha justificado atravesar sus accesos a memoria para fabricar una prueba de bloque puramente aritmético.',
        '', 'El materializador automático explora órdenes de asignación, MOV/XOR/INC/DEC/LEA/SHL/NEG/NOT y codificaciones ModR/M/SIB a partir de expresiones SSA; produjo ocho plegados adicionales de 15 bytes. Se midieron, pero comparten el rechazo por eliminar el diagnóstico. La búsqueda tiene presupuestos explícitos y no constituye una prueba de optimalidad global.',
        '', 'En **62 módulos NE**, las dos constantes aparentes de TOOLHELP (`MUL AH`, segmento1, offsets **0x2917** y **0x2AED**, offsets de archivo **0x2D17** y **0x2EED**) proceden de `MOV AH,0`. El inmediato tiene un fixup importado aditivo de un byte hacia **KERNEL ordinal114**, cuyo export absoluto en el proveedor examinado vale **8**. Por tanto no es cero después de cargar. Se rechaza el plegado ingenuo. La identidad condicionada AL×8 = (AL extendido a16)<<3 queda probada, pero no se admite como parche NE ni se le asignan costes de un CS de32 bits.',
        '', 'Evidencia: [barrido PE](corpus.json), [certificación de reubicaciones](certified-corpus.json), [NE y fixups](legacy-fixup-certification.json), [síntesis automática](automatic-constant-synthesis.json).',
        '', '## Multiplicaciones por −10, −100 y dos por28','',
        'KERNEL32: RVA **0x4D922** (−10) y **0x4D8A6** (−100), con las variantes de origen y SHA en el catálogo. Se conservó el resto de la secuencia hasta CMP para probar todos los flags finales; LEA/ADD/SUB/NEG/SHL se contrastan como programas completos, no como una suma de costes teóricos.',
        '', 'NTOSKRNL: las dos IMUL por28 comienzan en **0x15CB2** y **0x15CB5**. La reutilización requiere **ESI=2·EDI−1 y EAX=EDI**, garantizadas por las definiciones incluidas en la prueba. Sin ellas hay contraejemplos SAT. El spill original `MOV [EBP-14h],ESI`, RVA **0x15CAF**, se conserva y queda fuera del intervalo puramente aritmético medido: no se afirma haber cronometrado la función colocada completa.',
        '', '## Rendimiento por los cinco perfiles y frentes de Pareto','',
        'Se completaron **100 comparaciones pareadas con PIT**: 90 de alternativas y diez controles de reloj, con 16 muestras por comparación y 4.000 secuencias por muestra. Se verifica el estado completo antes del DEC del bucle. Los resultados proceden del intérprete de 86Box; no son ciclos de manual, medidas de silicio ni una mejora observada dentro de Windows. Incluyen instrumentación común. El perfil Am5x86 a160 MHz es experimental; su control133/160 pasa el margen de3%.',
        '', 'Ahorro de la alternativa más rápida en cada familia, en ciclos del modelo por secuencia (tamaño original → alternativo):','',
        '| Familia | Am386 DX40 | Intel DX2 | Intel DX4 | Am5x86 133 | Am5x86 160 |','|---|---:|---:|---:|---:|---:|']
    for name in windows:
        cells=[]
        for cpu in cpus:
            g=next(g for g in fronts if g['cpu']==cpu and g['family']==name);p=g['fastest'];old=windows[name]['original_bytes']
            cells.append(f"{p['paired_cycles_saved']:.2f} ({old}→{p['bytes']} B)")
        lines.append('| '+name+' | '+' | '.join(cells)+' |')
    lines += ['', 'Medición adicional de la ventana **completa con el spill original**:20 alternativas pareadas y cinco controles de reloj más, **125 comparaciones aritméticas/de control en total**. Un marco fijo y PUSH/POP EBP idénticos en ambas ramas aíslan la pila del contador del arnés; esos7 bytes de fixture no forman parte del parche. Se verifican todos los registros, EFLAGS y el valor escrito **0x2040607F**. La ventana fuente original ocupa17 bytes. Ahorros más rápidos por perfil:', '', '| Perfil | Ahorro con spill | Bytes fuente |','|---|---:|---:|']
    for cpu in cpus:
        row=max((r for r in spill_rows if r['cpu']==cpu),key=lambda r:r['cycles_saved'])
        lines.append(f"| {cpu} | {row['cycles_saved']:.2f} ciclos | {row['source_window_bytes']}→{row['alternative_source_window_bytes']} |")
    lines += ['', 'El acceso común sucede después de las mismas definiciones y antes de que diverja la aritmética: ambas escriben el mismo ESI, dirección y anchura. Su composición reutiliza la prueba SMT del tramo aritmético; no certifica la gestión de excepciones de Windows. Se conservan otros **cinco frentes con memoria**, separados de los veinte frentes puramente aritméticos. [Resultados y Pareto con spill](twice28-with-spill-costs/results.json), [CSV](twice28-with-spill.csv).']
    lines += ['', 'Se conservan los **25 frentes originales** y **20 frentes combinados** de las cuatro familias, manteniendo empates dentro de la resolución de dos ticks. Los plegados del diagnóstico aparecen únicamente como puntos de laboratorio. Las variantes más largas necesitan una colocación real: el ahorro medido no autoriza sobrescribir instrucciones vecinas.',
        '', 'Exportaciones: [catálogo JSON](catalog-final.json), [CSV de alternativas](catalog.csv), [Pareto combinado JSON](pareto.json), [Pareto CSV](pareto.csv), [medidas iniciales](costs/results.json), [medidas automáticas](extra-costs-00/results.json).',
        '', '## Compactación real de MSVCRT y reutilización para atomics','',
        'Se emitieron dos DLL de laboratorio desde el MSVCRT de WIN9XUPG identificado por SHA; entrada del auxiliar **0x40DC**. Se recalcularon las ramas internas y se comprobaron referencias directas, coincidencias RVA/VA, importaciones, reubicaciones y propiedad del CFG. La revisión v54 que liberaba4 bytes se conserva.',
        '', '| Variante | Instrucciones originales → nuevas | Espacio de código disponible |','|---|---:|---|',
        '| byte-compares | 49→47 | 13 bytes: [0x4161,0x416E) |',
        '| inline-tails | 49→46 | 36 bytes: [0x4168,0x416E) y [0x8496,0x84B4) |',
        '', 'Los rangos de versiones alternativas se solapan y no se suman. La segunda reintegra tres bloques OR y elimina tres JMP largos a cambio de dos cortos; no son trampolines de XADD/CMPXCHG. **Bytes reutilizados para atomics:0; trampolines XADD/CMPXCHG eliminados:0; reducción del archivo o de reservas de memoria:0.**',
        '', 'Z3 demuestra todos los registros y los cinco flags definidos al salir del auxiliar. AF es indefinido por el AND final; se demuestra también el llamador real hasta ADD ESP,4, donde los seis flags vuelven a estar definidos. La comparación independiente exhaustiva cubre **65.536 palabras de control, dos bases y cinco variantes:655.360 emulaciones**. Se conservan pila y lecturas. Las ROM privadas de cinco CPU prueban TF, RF en las rutas del manejador, DR6/DR7, fallos de lectura de código, argumento16 y retorno32 con reanudación. El breakpoint de ejecución se observó en Am386; los modelos486 no entregaron ese evento, por lo que esa cobertura no certifica depuración hardware486.',
        '', 'Hay **60 mediciones de función completa**, seis controles por CPU y por variante, incluyendo CALL, pila, RET y ramas. byte-compares mejora los seis caminos medidos: aproximadamente5–9 ciclos en Am386 y2 en los486. inline-tails varía entre una pérdida de11 y un ahorro de14 ciclos en Am386, y entre −4 y+4 en los486. Se conservan **30 frentes por CPU/palabra**, sin inventar frecuencias de ejecución ni escoger una variante global a partir de un único camino.',
        '', 'El mayor hueco es de30 bytes en una DLL Ring3. No hay sitios XADD/CMPXCHG locales alcanzables y sus importaciones Interlocked reales son Increment/Decrement. Los stubs nativos KERNEL32 ExchangeAdd15 y CompareExchange19 no caben juntos en30+6 sin nuevas transferencias y pruebas. En386 tampoco son instrucciones válidas. Faltan consumidor local compatible, vida del módulo, ruta por CPU y pruebas de atomicidad; no se usan secuencias no atómicas ni auxiliares Ring0 desde Ring3.',
        '', 'Evidencia: [byte-compares](compact/byte-compares/component.json), [inline-tails](compact/inline-tails/component.json), [prueba exhaustiva](compact/component-tests.json), [frentes de componentes](component-pareto.json), [CSV](component-pareto.csv), [restricciones de reutilización](atomic-space-reuse.json).',
        '', '## Traslado a los demás proyectos','',
        'Se instaló un paquete de investigación independiente en **11 proyectos**: NT4, XP386, XP486, laboratorio486, Server2003, laboratorio directo386, Windows98 FE/SE, ME, Vista486 y Windows7. Cada copia pasó37 comprobaciones: **407 en total**, 385 UNSAT y22 contraejemplos SAT permanentes. Los productos de anchura doble y la propagación se trasladan como técnicas; no se copian offsets, tiempos ni aprobaciones de Windows2000.',
        '', 'Cuatro pilotos nativos, de solo lectura, examinan NT4/NTOSKRNL, XP/NTDLL, Server2003/GDI32 y el laboratorio486/AACLIENT. La coincidencia constante de NT4 sigue sujeta al veto de diagnósticos. Ningún piloto cierra automáticamente entradas indirectas ni modifica un parche existente. [Registro y procedencia](cross-project-transfer.json).',
        '', '## Reproducción, conservación y obligaciones pendientes','',
        'Fuentes nuevas en la raíz del proyecto: constant_fold_v56.py (pruebas), arithmetic_knownbits_v56.py y scan_constant_multiplications_v56.py (CFG), certify_constant_facts_v56.py (reubicaciones), scan_legacy_constants_v56.py y certify_legacy_constants_v56.py (NE), constant_materialize_v56.py (síntesis), constant_costs_v56.py/extra_costs_v56.py (PIT), compact_helper_v56.py (emisión), validate_compact_v56.py (componente), compact_experiments_v56.py (ROM), map_atomic_reuse_v56.py (espacio), transfer_arithmetic_methods_v56.py (traslado), y finalize_constant_fold_v56.py (exportación). Los manifiestos guardan bytes, RVAs, mapas original→nuevo, SHA y rutas de cada consulta SMT y salida ROM.',
        '', 'Las pruebas rápidas se repiten con `python test_arithmetic_knownbits_v56.py`, `python test_constant_candidates_v56.py` y `python replay_regressions_v56.py`. Pasan1.632 contextos independientes de bits conocidos,3.072 comparaciones de programas emitidos y siete contraejemplos SAT reproducidos; tres consultas UNKNOWN permanecen rechazadas. Para regenerar solo los informes medidos: `python constant_costs_v56.py summarize`, `python extra_costs_v56.py 0 summarize`, `python twice28_memory_costs_v56.py summarize` y `python finalize_constant_fold_v56.py`. Después, `python verify_constant_fold_v56.py` verifica hashes y congela las fuentes nuevas. Las ROM se construyen con sus scripts y se ejecutan por nombre de perfil en escritorio privado; los resultados existentes evitan tener que repetir las medidas. No ejecutar preparadores antiguos que reconstruyan medios retirados.',
        '', 'La ISO activa v43, el único disco de prueba86Box y las referencias v47/v54/v55 permanecen intactos. No se usa QEMU ni se crean ISO/discos. La recuperación de medios históricos se documenta en [REGENERACION](../../documentation/maintenance-20261203/REGENERACION.md).',
        '', 'Continúan pendientes el cierre de entradas indirectas, la colocación real de las variantes aritméticas, cobertura de fxusbase.sys, excepciones/COW y concurrencia dentro del sistema, instalación, arranque, escritorio, aplicaciones y estabilidad prolongada con comparación estricta/experimental. El componente y sus ROM no sustituyen esas validaciones. [Puerta de promoción](release-gate.json). [Comprobación final de integridad](verification.json).']
    (O/'RESULTADO-ES.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    print('V56 CATALOG COMPLETE',len(measurements)+len(spill_rows),'arithmetic measurements;',len(fronts)+len(spill_cost['Pareto']),'arithmetic fronts;',len(cfronts),'component fronts;11 transfers PASS')

if __name__=='__main__':main()
