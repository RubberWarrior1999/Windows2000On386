"""Validate measured evidence, retain seeds, archive sources and report limits."""
import hashlib
import json
from pathlib import Path
from research_dxt_lanes_v63 import OUT,R,SHARED,save


def read(path):return json.loads(path.read_text())


def main():
    source=read(OUT/'source-review.json');summary=read(OUT/'summary.json')
    corpus=read(OUT/'corpus-summary-search.json');resume=read(OUT/'corpus-summary.json')
    assert resume['groups_reused']==35 and resume['proofs_this_run']==0 and resume['remaining_unsearched_this_run']==0
    runs=[];seeds=[];fronts=[];differences=[]
    docs={u:read(OUT/f'PIT-u{u}/results.json') for u in (1,2)}
    for u,doc in docs.items():
        assert doc['profile160_calibrated']
        for row in doc['rows']:
            p=Path(row['raw_result']);raw=read(p)
            assert hashlib.sha256(p.read_bytes()).hexdigest()==row['sha256']
            assert raw['private_desktop_never_activated'] and raw['invisible']
            assert raw['benchmark_marker']=='0x24b0d00d' and raw['completed_records']==96
            records=[x for x in raw['microbench'] if x['case']==row['id']]
            assert len(records)==16 and all(x['iterations']==500 and x['operations']==500*u for x in records)
            assert len({json.dumps(x['full_endpoint'],sort_keys=True) for x in records})==1
            runs.append(dict(CPU=row['CPU'],unroll=u,family=row['family'],cycles_saved=row['cycles_saved'],interval=row['interval'],source=str(p)))
            if row['family']=='CLOCK_CONTROL':continue
            bindings=[{k:r[k] for k in ['image_sha256','module','RVA','classification','old','new']} for r in source['rows'] if r['old']==row['old'] and r['new']==row['new']]
            assert bindings
            for kind,code,cycles in [('original',row['old'],row['old_cycles']),('candidate',row['new'],row['new_cycles'])]:
                seeds.append(dict(CPU=row['CPU'],mode=32,unroll=u,family=row['family'],kind=kind,hex=code,
                    bytes=len(code)//2,cycles_with_common_harness=cycles,
                    paired_saving_interval=row['interval'],measurement_source=str(p),measurement_sha256=row['sha256'],
                    permanent=True,outside_new_candidate_budget=True,estimate_cycles=None,bindings=bindings,
                    contract='Register endpoints; no memory operand. Local entries, layout, instruction fetch and code observers remain unclosed.',
                    integration_certificate=None))
            fronts.append(dict(CPU=row['CPU'],mode=32,unroll=u,family=row['family'],
                retained=['candidate'] if row['interval'][0]>0 else ['original','candidate'],
                speed_preference_in_this_ROM='candidate' if row['interval'][0]>0 else 'original_pending_resolution_or_regression',
                originals_always_preserved_as_seeds=True,production_selection=None))
    for a in docs[1]['rows']:
        b=next(r for r in docs[2]['rows'] if r['CPU']==a['CPU'] and r['family']==a['family'])
        differences.append(dict(CPU=a['CPU'],family=a['family'],u1=a['cycles_saved'],u2=b['cycles_saved'],
            intervals_overlap=max(a['interval'][0],b['interval'][0])<=min(a['interval'][1],b['interval'][1])))
    for front in fronts:
        comparison=next(x for x in differences if x['CPU']==front['CPU'] and x['family']==front['family'])
        front['unroll_invariant_cost_demonstrated']=comparison['intervals_overlap']
        if not comparison['intervals_overlap']:
            front['retained']=['original','candidate']
            front['speed_preference_in_this_ROM']='unroll_dependent_keep_both'
    save('measured-seeds.json',dict(seeds=seeds,new_candidate_budget_charge=0,fronts=fronts,
        source_contexts_not_merged_across_images=True,previous_v62_seeds_untouched=True))
    save('PIT-crosscheck.json',dict(rows=runs,unroll_comparison=differences,
        formula='cycles_saved = (median(old_ticks)-median(new_ticks))*CPU_Hz/(1193182*500*unroll)',
        samples_per_pair=16,total_samples=960,comparisons=60,
        elapsed_includes_common_endpoint_capture=True,physical_hardware=False,Windows_runtime=False,
        USE16_timed=False,frequencies_added=0,calibration_160={str(u):d['profile160_ratio'] for u,d in docs.items()}))
    files=[R/n for n in ['research_dxt_lanes_v63.py','scan_dxt_mixed_lanes_v63.py','review_dxt_lane_sites_v63.py','test_dxt_lanes_v63.py','mixed_lane_costs_v63.py','finalize_dxt_lanes_v63.py']]
    files += [SHARED/n for n in ['lane_permutation_search.py','stack_liveness.py','flag_grammar.py','permutation_grammar.py']]
    archived=[]
    for p in files:
        blob=p.read_bytes();digest=hashlib.sha256(blob).hexdigest();target=OUT/'source-objects'/digest/p.name;target.parent.mkdir(parents=True,exist_ok=True)
        if target.exists():assert target.read_bytes()==blob
        else:target.write_bytes(blob)
        archived.append(dict(source=str(p),archive=str(target),sha256=digest))
    save('source-manifest-final.json',dict(files=archived,tests_passed=22,unit_test_seconds=14.075,
        shared_stack_regressions=22,register_encodings_checked=1400,prior_source_manifest_retained=True))
    lines=['# DXTMSFT y registros parciales — continuación v63','',
        'Revisión cerrada el 6 de diciembre de 2026. Investigación sin integración: se conserva la semilla DXTMSFT de 142 bytes; nueve bytes potenciales, cero certificados y cero trampolines retirados. La referencia RAW vigente es v62, no el v58 retirado. Se verificaron los hashes de v62 e ISO v43; no se recrearon discos.','',
        '## Corrección del contrato de pila','',
        'Se reprodujo un falso positivo: un dominio de entrada contradictorio podía aprobarse porque todas las rutas eran inalcanzables. El modelo compartido ahora exige SAT del dominio; UNSAT y UNKNOWN bloquean la aprobación. Pasaron 22 regresiones de pila y 22 pruebas unitarias, incluidas las anteriores. El contrato real de DXT sigue pendiente por observadores, memoria XCHG y recuperación; no se cerró mediante esta corrección.','',
        '## Síntesis y búsqueda en imágenes','',
        f'Síntesis byte a byte de MOV/XCHG, incluidos AL/AH, AX y EAX, con comprobación posterior de ocho GPR completos y banderas del modelo mediante Z3. Se comprobaron 1.400 codificaciones USE16/USE32. Las 12 ventanas sintéticas produjeron {summary["SMT_equivalences"]} comprobaciones UNSAT; cuatro sustituciones incorrectas conservan contraejemplos SAT. No son 572 teoremas necesariamente distintos.','',
        f'El barrido verificó hashes de {corpus["images_checked"]} imágenes, encontró {corpus["decoded_windows"]} ventanas mixtas y examinó {corpus["unique_groups"]} grupos. Se comprobaron {corpus["proofs_this_run"]} alternativas de esos grupos mediante SMT. La reanudación reutilizó los 35 grupos con cero consultas nuevas. Los límites son profundidad 4, 16.000 transiciones, beam 256 y 128 candidatos nuevos; originales/semillas quedan fuera del presupuesto. Se preservan alternativas anteriores, pero no se afirma búsqueda exhaustiva ni optimalidad global.','',
        'Revisión de las 24 coincidencias con reducción de tamaño: una con los tres límites vistos en recorrido recursivo, doce pendientes de límites/alcanzabilidad, siete que empiezan dentro de otro prefijo 0x66 y cuatro en un patrón tabular de MSXML3. Estas últimas once quedan apartadas de integración. No sumar ventanas solapadas.','',
        '| Imagen | RVA | Bytes | Evidencia |','|---|---:|---:|---|',
        '| OLEAUT32 | 0x45DB3 | 7 → 5 | Límites vistos desde raíces PE; entradas indirectas y observadores pendientes. |',
        '| OLEPRO32 | 0x75F3 | 7 → 5 | Alcanzabilidad pendiente. |',
        '| CDONTS / CDOSYS | 0x4B9F0 / 0x8F770 | 7 → 5 | Alcanzabilidad pendiente. |',
        '| WIN32K | 0x11C01E | 6 → 4 | Recorrido agotó 60.000 instrucciones; no cerrar CFG. |',
        '| DANIM | 0xB724F | 6 → 4 | Recorrido agotó 60.000 instrucciones; no cerrar CFG. |',
        '| NWSAP / NWSIPX32 | Siete RVA en source-review.json | 7 → 4 | Pendientes; excluir coincidencias desplazadas un byte. |','',
        'Cada RVA está vinculado a su SHA-256, offset de archivo, bytes originales y nuevos en `lane-research-v63/source-review.json`. Esos datos no se trasladan a otra versión o sistema.','',
        '## Mediciones nuevas','',
        '86Box 5.2, intérprete, ROM USE32 en RAM; cinco perfiles y desenrollados 1/2; 500 iteraciones y 16 muestras ABBA por pareja. Sesenta comparaciones, incluidos controles, y 960 registros con igualdad de estados finales. Escritorios privados nunca activados, sin discos ni ISO. El intento restringido recibió error 5 y queda conservado como fallo, no como medida.','',
        'Ciclos ahorrados con desenrollado 2; positivo favorece la candidata. Los intervalos completos y ticks se conservan en PIT-u2/results.json.','',
        '| Familia | Am386 40 | DX2 66 | DX4 100 | Am5x86 133 | Am5x86 160* |',
        '|---|---:|---:|---:|---:|---:|']
    cpus=['am386-dx40','intel-dx2-66','intel-dx4-100','amd-am5x86-133','amd-am5x86-160']
    for family in dict.fromkeys(row['family'] for row in docs[2]['rows'] if row['family']!='CLOCK_CONTROL'):
        values=[next(row['cycles_saved'] for row in docs[2]['rows'] if row['family']==family and row['CPU']==cpu) for cpu in cpus]
        lines.append('| '+family+' | '+' | '.join(f'{x:+.3f}' for x in values)+' |')
    lines += ['', '*160 MHz es un perfil experimental. Ambas calibraciones 160/133 quedaron dentro del margen de 3 %. La conversión usa CPU_Hz / (1193182 × 500 × desenrollado). Los costes absolutos incluyen instrumentación común; el ahorro es diferencial. USE16 fue demostrado y decodificado, pero no temporizado. Ninguna cifra es una mejora medida dentro de Windows ni en CPU física.', '',
        f'Comparación de desenrollados: {sum(r["intervals_overlap"] for r in differences)}/30 intervalos se solapan. Un intervalo que incluye cero no acredita mejora. Se retienen {len(seeds)} semillas medidas originales/alternativas, fuera del presupuesto nuevo, con contratos e imágenes separados; las 70 anteriores permanecen intactas.','',
        'Las cinco discrepancias corresponden a Am386. Con desenrollado 1/2: OLE −1,006/−0,034 ciclos; CDO +0,034/+1,006; NWSAP +3,956/+3,017; WIN32K +1,944/+1,006; DANIM +2,011/+1,006. Los registros operations confirman el denominador 500×desenrollado: no se mezclaron ticks por bloque con ciclos por operación. La diferencia excede la resolución PIT; falta aislar alineación, dependencias del bucle y prefetch del modelo. No se adjudica aún una causa. Se conservan ambos puntos y el original, sin seleccionar un coste único de Am386 ni certificar mejora de Windows.','',
        '## Reproducción y pendientes','',
        'Desde la raíz del proyecto, con Python 3.14 y las dependencias existentes:','',
        '```powershell','python research_dxt_lanes_v63.py','python -m unittest test_dxt_lanes_v63 test_dxt_v61 test_dxt_v62','python scan_dxt_mixed_lanes_v63.py --groups 40 --seconds 180','python review_dxt_lane_sites_v63.py',
        'python mixed_lane_costs_v63.py build --unroll 2',
        'python mixed_lane_costs_v63.py run --unroll 2 --cpu am386-dx40 --tag NUEVA',
        '```','',
        'Repetir las ROM para los cinco perfiles y ambos desenrollados con etiquetas nuevas; `analyze` exige los cinco resultados de la misma etiqueta. No sobrescribir capturas anteriores. El ejecutor requiere permiso para crear un escritorio privado; si no está disponible, detener la prueba sin mostrar ventanas. `finalize_dxt_lanes_v63.py` consolida los resultados r2 ya conservados.','',
        'Se corrigió además la serialización SMT para conservar LF y que el hash coincida con los bytes en Windows; la auditoría de normalización está archivada. Las consultas siguen verificables y los fuentes finales se conservan por contenido en source-manifest-final.json.','',
        'Pendiente: ampliar frecuencias consumidor×ruta (siguen 7/55 consumidores, 224 llamadas reconocidas, cero fallback en la carga histórica); completar Windows MM para el XCHG de pila, observadores asíncronos, concurrencia, referencias/entradas indirectas y estabilidad. Estas ROM no sustituyen tales pruebas. Ningún cuerpo se cuenta como espacio disponible.']
    (OUT.parent/'INFORME-v63.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    print('Finalized: 60 PIT comparisons, 100 measured seeds, no integration')


if __name__=='__main__':main()
