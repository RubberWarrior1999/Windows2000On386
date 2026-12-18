"""Compile local proofs, three-state observations and conservative cost fronts."""
import collections,csv,hashlib,importlib.util,json,shutil,statistics,sys,zlib
from pathlib import Path
from active_helpers_v58 import R,O,read,save,sha,dependency
def file_sha(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for block in iter(lambda:f.read(4<<20),b''):h.update(block)
    return h.hexdigest()
def main():
    dependency('z3');inv=read(O/'inventory-activation.json');runtime=read(O/'runtime-inventory.json');synthesis=read(O/'synthesis.json');banks=read(O/'window-costs/banks.json')['banks'];measurements=[]
    for bank in banks:
        result=read(O/'window-costs'/bank/'rom/results.json');assert result['status']=='PASS'
        measurements += [dict(x,bank=bank) for x in result['results'] if x['family']!='CLOCK_CONTROL']
    # Transfer the generic dominance checker, never its foreign candidate data.
    source=R.parent/'server2003-global-scheduler-v28/contract_pareto_v47.py';folder=O/'source';folder.mkdir(exist_ok=True);copy=folder/'contract_pareto.py';shutil.copy2(source,copy)
    spec=importlib.util.spec_from_file_location('local_contract_pareto',copy);pareto=importlib.util.module_from_spec(spec);spec.loader.exec_module(pareto)
    by=collections.defaultdict(list)
    for m in measurements:
        assert file_sha(m['raw_result'])==m['raw_result_sha256']
        actual=read(m['raw_result']);records=[x for x in actual['microbench'] if x['case']==m['id']];old=[x['ticks'] for x in records if x['variant']==0];new=[x['ticks'] for x in records if x['variant']==1]
        factor=m['two_tick_resolution']/2;m['saving_interval']=[(min(old)-max(new))*factor,(max(old)-min(new))*factor]
        for site in m['sites']:by[(site['image_sha256'],site['rva'],m['cpu'])].append((site,m))
    fronts=[]
    for (identity,rva,cpu),group in by.items():
        site,base=group[0];reference=base['old_block_cycles'];contract=pareto.opaque(dict(image_sha256=identity,RVA=rva,CPU=cpu,precondition=True,mode=32,
            registers='all eight complete GPRs',flags='all architectural flags preserved by register-only grammar',memory='no data access in window',
            exception_scope='endpoint before unchanged continuation; fetch faults, external entries and relocated exception PCs not certified',diagnostic_coverage='not a hardware diagnostic',integration_approved=False),
            universe='windows2000-local-window-'+identity+'-'+str(rva),verified=True)
        common=dict(kind='measured',CPU=cpu,model='86Box5.2 interpreter',environment='private ROM PIT, unroll1,5000 iterations,16 ABBA samples; paired normalization',workload=base['old'],metric='cycles including common harness')
        points=[dict(id='original',bytes=base['original_bytes'],hex=base['old'],contract=contract,cost=dict(common,lower=reference-base['two_tick_resolution'],upper=reference+base['two_tick_resolution'],evidence=base['raw_result_sha256']))]
        for _,m in group:
            low,high=m['saving_interval'];points.append(dict(id=m['new'],bytes=m['new_bytes'],hex=m['new'],contract=contract,
                cost=dict(common,lower=reference-high,upper=reference-low,evidence=m['raw_result_sha256']),paired_cycles_saved=m['cycles_saved'],saving_interval=[low,high]))
        front=pareto.frontier(points);fronts.append(dict(image_sha256=identity,module=site['module'],RVA=rva,CPU=cpu,research=front,integration_eligible=[],frequency=None,certified_free_bytes=0))
    checks=[]
    for row in read(R/'documentation/maintenance-20261203/cleanup-result.json')['preserved']:
        got=file_sha(row['path']);assert got==row['sha256'];checks.append(dict(row,current_sha256=got,unchanged=True))
    identities=[]
    for cert in runtime['results']:
        if cert['contract']['selector_kind']!='kernel':continue
        before=zlib.decompress((Path(cert['snapshots'])/'loaded.zlib').read_bytes());after=zlib.decompress((Path(cert['snapshots'])/'effective.zlib').read_bytes())
        for site in runtime['identity_check_JMPs']:
            if site['source_sha256']!=cert['disk_sha256']:continue
            at=site['rva'];length=len(bytes.fromhex(site['actual_bytes']));assert before[at:at+length]==after[at:at+length]
            identities.append(dict(image_sha256=cert['disk_sha256'],CPU=cert['contract']['CPU'],RVA=at,helper_RVA=site['helper_rva'],purpose='driver_identity_validation',preserved=True,elimination_authorized=False))
    import select_performance_profile_v57 as gate
    diagnostic=[]
    for machine,family,speed,multi in gate.QUALIFIED:
        config=dict(machine=machine,cpu_family=family,cpu_speed=str(speed),cpu_multi=str(multi),cpu_use_dynarec='0');decision=gate.choose('single-MUL',gate.QUALIFIED_SHA,config);assert decision['diagnostic_exception_allowed']
        assert not gate.choose('single-MUL','0'*64,config)['diagnostic_exception_allowed'];diagnostic.append(dict(config=config,decision=decision))
    save('single-MUL-independent.json',dict(qualification=diagnostic,original_attempts=65536,specialized_attempts=1,lost_coverage='Failures occurring after the first multiplication are no longer observed',
        separate_contract_domain=True,physical_hardware_qualified=False,strict_original_preserved=True,no_new_integration_certificate=True))
    save('contract-frontiers.json',dict(frontiers=fronts,dominance_checker_sha256=file_sha(copy),source='Generic checker only; all images, proofs, addresses and measurements locally bound'))
    save('measurements.json',dict(results=measurements,CPU_profiles=5,kind='86Box/PIT, not physical CPUs or Windows throughput'))
    save('reference-checks.json',dict(media=checks,identity_check_observations=identities,strict_reference_changed=False,ISO_changed=False))
    fields=['cpu','old','new','original_bytes','new_bytes','cycles_saved','two_tick_resolution','bank','raw_result_sha256']
    with (O/'measurements.csv').open('w',newline='') as f:w=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore');w.writeheader();w.writerows(measurements)
    active=collections.Counter(s['purpose'] for c in runtime['results'] if c['contract']['CPU']=='am386-dx40' for s in c['sites'] if s['active_helper_transfer'])
    summary=dict(current_PE_images=len(inv['images']),NE_images=62,three_state_certificates=len(runtime['results']),selector_images=runtime['images_with_selector'],unresolved_selectors=len(runtime['unresolved']),
        Am386_installed_transfers=dict(active),identity_JMPs=16,identity_preservation_observations=len(identities),proved_windows=len(synthesis['windows']),SMT_proofs=synthesis['SMT_attempts'],unique_measured_pairs=len(measurements)//5,
        measured_pair_CPU_cases=len(measurements),contract_frontiers=len(fronts),integration_approvals=0,certified_free_bytes=0,ISO_changes=0,
        live_Windows_snapshots=False,USE16_costs_not_inferred=True,frequency_profiles=None)
    save('summary.json',summary)
    text=f'''# Auxiliares activos y SSA de Windows 2000 — v58

Se inventariaron {summary['current_PE_images']} imágenes PE actuales y 62 módulos NE locales. Los dos archivos ausentes del inventario antiguo se resolvieron mediante copias locales con SHA-256 idéntico; no se reconstruyó ninguna ISO.

## Tres estados y finalidad de cada auxiliar

Se ejecutaron los selectores de {summary['selector_images']} imágenes en cinco configuraciones: {summary['three_state_certificates']} certificados separados por imagen, perfil y contrato. Se conservaron imagen en disco, imagen cargada y bytes posteriores a la inicialización. Son ejecuciones de componentes en Unicorn con entradas explícitas de cargador, familia de CPU y NtProtect; no son capturas de Windows arrancado ni pruebas de hardware físico.

Para Am386 se observaron {sum(active.values())} transferencias a auxiliares: {dict(active)}. Los cuatro perfiles 486/Am5x86 conservaron las rutas nativas de estos selectores. Las referencias compartidas y los bytes de cada sitio están en `runtime-inventory.json` y `runtime/*/certificate.json`. La existencia de un desvío no demuestra su frecuencia.

Los 16 JMP de comprobación de identidad de controladores se mantienen separados. Sus bytes se conservaron en las {len(identities)} observaciones por perfil. No son auxiliares atómicos ni espacio libre autorizado. Los dos enganches #UD se verificaron en los núcleos; no se dedujo de ello que cada registro histórico fuera una entrada activa del despachador.

## Ventanas y pruebas

La búsqueda produjo {summary['proved_windows']} ventanas locales con {summary['SMT_proofs']} alternativas verificadas mediante Z3. Se comprueban todos los GPR completos y las banderas al final de la ventana. Las ventanas de copia terminan antes de memoria, control o escrituras parciales. Las regresiones compartidas distinguen la redefinición completa de una parcial, preservan bits altos y rechazan observaciones antes de eliminar el temporal.

El motor compartido combina MOV/XCHG, expresiones afines, relaciones posteriores a DIV/IDIV y longitudes exactas. Conserva la división original y sus caminos #DE. Una consulta general de división quedó UNKNOWN con el presupuesto inicial; no se admitió como prueba. La identidad modular se comprobó por composición a partir del contrato arquitectónico de división exitosa.

Las fronteras de instrucciones se verificaron mediante CFG; las entradas indirectas, los fallos de lectura de instrucciones y la integración de PCs de excepción siguen sin certificado. `effective-synthesis.json` registra también la búsqueda próxima a auxiliares instalados, incluidos sus rechazos. Los 44 grupos de copia encontrados en NE no reciben costes USE32.

## Mediciones y frentes

Se midieron {summary['unique_measured_pairs']} pares distintos en los cinco perfiles: {len(measurements)} casos, con 16 muestras AB/BA, PIT de 1.193.182 Hz y 5.000 iteraciones por ventana. Los informes incluyen snapshots finales de ocho registros y EFLAGS. Los bancos se ejecutaron en escritorios privados nunca mostrados, sin discos ni ISO.

`measurements.csv` contiene los ahorros por codificación y CPU. `contract-frontiers.json` conserva las alternativas no dominadas con intervalos conservadores, dentro del contrato de cada imagen/RVA/CPU. Los costes absolutos incluyen instrumentación común; el ahorro es una diferencia emparejada. No se presentan como ciclos de manual, medidas de hardware físico ni aceleración observada dentro de Windows.

La regresión de 10 bytes confirma que la variante directa de 6 bytes ahorra aproximadamente un ciclo en Am386; la de 5 bytes empata allí y pierde unos dos ciclos en los perfiles 486/Am5x86. Estas medidas de regresión no se asignan a sitios ajenos automáticamente. Las mediciones de las ventanas reales se conservan por separado.

## Especialización diagnóstica y referencias

single-MUL permanece en un dominio independiente: reduce 65.536 intentos a uno y deja de detectar fallos posteriores a la primera multiplicación. Solo se conserva la habilitación para el ejecutable exacto de 86Box y configuraciones previamente cualificadas. El original sigue siendo la referencia para hardware o emuladores no verificados. No se extendió su autorización de integración.

La ISO v43 y el último disco de 86Box coinciden con sus SHA-256 conservados. No se modificaron binarios ni se promovió ninguna variante. Bytes certificados para reutilización: 0. Mejoras dentro de Windows y frecuencia por RVA: no medidas.

## Reproducción

Desde el directorio del proyecto, ejecutar con Python: `active_helpers_v58.py`, `enrich_helpers_v58.py`, `ssa_helpers_v58.py scan`, `ssa_helpers_v58.py synthesize`, `legacy_helpers_v58.py`, `runtime_helpers_v58.py --scope all`, `effective_windows_v58.py`. Las ROM de regresión se preparan con `costs_helpers_v58.py prepare` y `build`; las ventanas reales con `measure_windows_v58.py prepare`, `build --bank b000` y `all`. El lanzador requiere acceso al escritorio privado de Windows y reutiliza resultados completados. No ejecutar `prepare` sobre una revisión de mediciones ya sellada: crear una revisión nueva si cambian entradas. `report_helpers_v58.py` compila las tablas, comprueba referencias y genera este informe.

El código compartido y sus regresiones están en `superopt-shared-ssa-v58`; los nueve proyectos reciben adaptadores aditivos con hashes. No se copian offsets, medidas ni certificados de integración entre proyectos.
'''
    (O/'INFORME.md').write_text(text,encoding='utf-8');print('REPORT',summary,flush=True)
if __name__=='__main__':main()
