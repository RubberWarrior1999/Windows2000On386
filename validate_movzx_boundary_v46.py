"""Apply NT4's same-boundary MOVZX idea to the exact Windows 2000 MSVCRT site.

Laboratory validation and isolated ROM timings only; no media or guest edits.
"""
import inspect
import json
import statistics
import subprocess
import sys
import re
import validate_boolean_candidates_v45 as v
import boolean_algebra_v43 as q

OUT = v.R / 'reports/movzx-boundary-v46'
NT4 = v.R.parent / 'nt4-386-audit'
sys.path.insert(0, str(NT4))


def semantic():
    OUT.mkdir(exist_ok=True)
    c = next(x for x in v.candidates() if x['id'] == 7)
    old = bytes.fromhex(c['old_bytes'])
    assert old.hex() == '33c9668bca81e1000c000081f900040000'
    new = old[:2] + bytes.fromhex('0fb7') + old[4:]
    assert v.sha_file(c['source']) == c['sha256']
    p = v.d.pefile.PE(c['source'])
    assert p.get_data(c['rva'],len(old)) == old
    a = list(v.d.MD.disasm(old,c['rva']))
    b = list(v.d.MD.disasm(new,c['rva']))
    assert [(i.address,i.size) for i in a] == [(i.address,i.size) for i in b]
    proofs=[]
    for end in [2,5,11,17]:
        ar,af,au=q.model(old[:end]);br,bf,bu=q.model(new[:end])
        assert au == bu
        s=q.z.Solver();s.add(q.z.Or(*([ar[r]!=br[r] for r in q.GPRS]+[af[f]!=bf[f] for f in q.FLAGS if f not in au])))
        assert s.check()==q.z.unsat
        path=OUT/('prefix-%d.smt2'%end);path.write_text(s.to_smt2())
        proofs.append(dict(boundary=c['rva']+end,prefix_bytes=end,result='UNSAT',
                           all_GPRs_and_defined_flags=True,undefined_flags=sorted(au),
                           undefined_flag_provenance='Identical XOR/AND opcode, inputs and instruction boundaries; neither MOV variant changes flags',
                           query=str(path),sha256=v.sha_file(path)))
    # The zeroing predecessor is required; an arbitrary ECX at the MOV entry
    # would distinguish partial MOV from zero-extension.
    ar,_,_=q.model(old[2:5]);br,_,_=q.model(new[2:5]);s=q.z.Solver()
    s.add(ar['ecx']!=br['ecx']);assert s.check()==q.z.sat
    rooted,bad,data,unknown,targets,relocs=v.static_index(p,c['sha256'])
    assert all(i.address in rooted and i.address not in bad for i in a)
    assert not any(c['rva']<t<c['end'] for t in targets)
    assert not any(c['rva']<r+4 and c['end']>r for r in relocs)
    incoming={i.address:set() for i in a[1:]}
    for at,(size,op,args) in rooted.items():
        if at+size in incoming and op not in ('jmp','ret','retf','iret','iretd','int3','ud2','hlt'):
            incoming[at+size].add(at)
    for before,after in zip(a,a[1:]):assert incoming[after.address]=={before.address}
    report=dict(status='SAME_BOUNDARY_SYMBOLIC_PASS_LAB_ONLY',module=c['module'],rva=c['rva'],
                source=c['source'],source_sha256=c['sha256'],original=old.hex(),replacement=new.hex(),
                original_asm=[i.mnemonic+' '+i.op_str for i in a],
                replacement_asm=[i.mnemonic+' '+i.op_str for i in b],
                original_instruction_lengths=[i.size for i in a],proofs=proofs,
                original_proposals=[6,7],unique_site_count=1,bytes_reclaimed=0,
                exact_change=dict(rva=c['rva']+2,old='668bca',new='0fb7ca'),
                conditional_on_unchanged_XOR_predecessor=True,
                arbitrary_interior_entry_counterexample=str(s.model()),
                no_known_interior_entries_or_relocations=True,
                unresolved_indirect_edges_in_image=len(unknown),
                other_sites=dict(kernel_UP='MOVZX changes flags and instruction size at the proposed AND site',
                                 kernel_MP='Same blocker as UP',
                                 msvcrt_sign_mask='No analogous partial-register copy in this proposal'),
                ISO_modified=False,guest_modified=False,production_integration_approved=False)
    v.dump(OUT/'semantics.json',report)
    return report


def native():
    r=json.loads((OUT/'semantics.json').read_text())
    old=bytes.fromhex(r['original']);new=bytes.fromhex(r['replacement'])
    baseline=v.OUT/'native-windows.c'
    base_meta=json.loads((v.OUT/'native-windows-result.json').read_text())
    assert v.sha_file(baseline)==base_meta['source_sha256']
    source=baseline.read_text();arrays=[]
    for i,end in enumerate([2,5,11,17],1):
        for name,raw in [('old',old[:end]),('new',new[:end])]:
            arrays.append('static const unsigned char %s%d[]={%s};'%(name,i,','.join(map(str,raw))))
    source,n=re.subn(r'static const unsigned char (?:old|new)\d+\[\]=\{[^}]+\};\n','',source)
    assert n==14
    source=source.replace('static Sequence sequences[]=', '\n'.join(arrays)+'\nstatic Sequence sequences[]=')
    source,n=re.subn(r'static Sequence sequences\[\]=\{[^\n]+;',
                    'static Sequence sequences[]={'+','.join('{old%d,new%d,sizeof(old%d)}'%(i,i,i) for i in range(1,5))+'};',source)
    assert n==1
    source=source.replace('i<7;i++','i<4;i++').replace('4480','2560').replace('2240','1280').replace('8960','5120')
    source=source.replace('\\"proposals\\":7','\\"proposals\\":4')
    oldlog=str(v.OUT/'native-windows-result.json');log=OUT/'native-prefix-results.json'
    assert json.dumps(oldlog) in source
    source=source.replace(json.dumps(oldlog),json.dumps(str(log)))
    path=OUT/'native-prefix.c';path.write_text(source)
    exe=OUT/'native-prefix.exe';args=list(base_meta['compiler_command'])
    args[args.index('-o')+1]=str(exe);args[-2]=str(path)
    build=subprocess.run(args,capture_output=True,text=True,timeout=60,creationflags=0x08000000)
    assert build.returncode==0,build.stderr
    run=subprocess.run([str(exe)],timeout=60,creationflags=0x08000000)
    assert run.returncode==0
    result=json.loads(log.read_text());assert result['status']=='PASS' and result['proposals']==4
    result.pop('padding_is_test_fixture_only',None)
    result.update(prefix_boundaries=[2,5,11,17],all_original_instruction_addresses_preserved=True,
                  padding_used=False,proposals_mean_prefix_tests=True,
                  source_sha256=v.sha_file(path),exe_sha256=v.sha_file(exe),compiler_command=args,
                  limits='Normal native execution and continuous AV after each prefix, not a Windows2000 #DB/DRx/TF guest test')
    v.dump(log,result)
    print('Native prefixes PASS',result['differential_cases'],flush=True)


def bench_module():
    import boolean_bench_v24 as b
    b.BENCH=OUT/'bench'
    r=json.loads((OUT/'semantics.json').read_text())
    raw=lambda h:'.byte '+','.join(map(str,bytes.fromhex(h)))+';'
    b.CASES=[('win2000-msvcrt-preserved-boundaries',raw(r['original'][:22]),raw(r['replacement'][:22]),5000)]
    source=inspect.getsource(b.build)
    for old,new in [('mov ecx,{iterations}','mov ebx,{iterations}'),
                    ('dec ecx;jnz','dec ebx;jnz'),('mov edi,eax;call clock','mov edi,ecx;call clock')]:
        assert source.count(old)==1
        source=source.replace(old,new)
    exec(compile(source,'win2000-v46-benchmark-adapter','exec'),b.__dict__)
    return b


def run_bench(name):
    b=bench_module()
    import boot_86box_private_v14 as private
    private.ROOT=v.R
    # This installation includes the VGA/auxiliary ROM set. The Windows2000
    # executable copy has no ROM directory and stops before guest RAM exists.
    launch=inspect.getsource(private.main)
    needle="exe=ROOT/'emulator52/86Box.exe'"
    assert launch.count(needle)==1
    launch=launch.replace(needle,'exe=Path('+repr(str(NT4/'emulator52/86Box.exe'))+')')
    exec(compile(launch,'win2000-v46-private-launcher','exec'),private.__dict__)
    suffix='-'+sys.argv[3] if len(sys.argv)>3 else ''
    sys.argv=[sys.argv[0],'win2000-movzx-v46-'+name+suffix,'90']
    private.main(vm_dir=b.BENCH/name,summary_fn=b.summarize,
                 stop_when=lambda r:r['benchmark_marker']=='0x24b0d00d',cpu_label=name)


def summarize():
    b=bench_module();manifest=json.loads((b.BENCH/'manifest.json').read_text());rows=[]
    signatures={'am386-dx40':0x308,'intel-dx2-66':0x433,'intel-dx4-100':0x483,'amd-am5x86-133':0x4e0}
    for profile in b.PROFILES:
        path=v.R/'reports'/('win2000-movzx-v46-'+profile['name'])/'result.json'
        retry=v.R/'reports'/('win2000-movzx-v46-'+profile['name']+'-retry2')/'result.json'
        if retry.exists():path=retry
        r=json.loads(path.read_text());assert r['benchmark_marker']=='0x24b0d00d'
        assert r['completed_records']==16 and int(r['reset_EDX_signature'],16)==signatures[profile['name']]
        assert r['invisible'] and r['private_desktop_never_activated']
        data=r['microbench'];assert len({(x['result'],x['memory']) for x in data})==1
        a=[x['ticks'] for x in data if x['variant']==0];c=[x['ticks'] for x in data if x['variant']==1]
        old,new=statistics.median(a),statistics.median(c)
        rows.append(dict(cpu=profile['name'],old_median_ticks=old,new_median_ticks=new,
                         emulated_cycles_saved_per_iteration=(old-new)*profile['speed']/(1193182*80000),
                         samples=len(data),checksums_equal=True,result=str(path),sha256=v.sha_file(path)))
    v.dump(OUT/'timings.json',dict(status='PASS',results=rows,ROM_sha256=manifest['rom_sha256'],
                engine_exe_sha256=v.sha_file(NT4/'emulator52/86Box.exe'),
                scope='Isolated low-RAM 86Box 5.2 interpreter PIT microbenchmark, not physical 386 or Windows2000 throughput'))
    semantic=json.loads((OUT/'semantics.json').read_text())
    native=json.loads((OUT/'native-prefix-results.json').read_text())
    assert native['status']=='PASS' and native['differential_cases']==2560
    assert v.sha_file(OUT/'native-prefix.c')==native['source_sha256']
    assert v.sha_file(OUT/'native-prefix.exe')==native['exe_sha256']
    native.pop('padding_is_test_fixture_only',None)
    v.dump(OUT/'native-prefix-results.json',native)
    semantic.update(status='SAME_BOUNDARY_FUNCTIONAL_AND_MICROBENCH_PASS_NOT_INTEGRATED',
                    native_validation=str(OUT/'native-prefix-results.json'),
                    timings=str(OUT/'timings.json'),
                    integration_candidate=True,production_integration_approved=False,
                    pending=['Containing-function indirect-entry and raw pointer admission',
                             '386-only CPU selection preserving original 486-and-higher route',
                             'Guest #DB/TF/DRx, page-fault resume and actual Windows2000 execution'])
    v.dump(OUT/'semantics.json',semantic)
    lines=['# Alternativa MOVZX tomada del trabajo de NT 4', '',
           'Existe una alternativa concreta para las propuestas 6 y 7 de Windows 2000: '
           'un único sitio de MSVCRT.DLL, RVA 0x4117, variante de I386/WIN9XUPG.', '',
           '```asm','xor   ecx, ecx','movzx ecx, dx       ; sustituye MOV CX,DX en RVA 0x4119',
           'and   ecx, 0x0c00','cmp   ecx, 0x0400   ; continuación original sin cambios','```','',
           'Se conserva XOR y AND. Sólo cambian 66 8B CA por 0F B7 CA; las longitudes '
           'siguen siendo 2, 3, 6 y 6 bytes. No se ahorran bytes y no se añaden NOP ni saltos.', '',
           '## Comprobación de estados', '',
           'Pasaron cuatro consultas SMT sobre todos los registros y flags definidos, una '
           'en cada límite. Los productores de flags indefinidos permanecen idénticos con '
           'los mismos operandos. Pasaron 2.560 comparaciones nativas, 1.280 con fallos '
           'continuos de memoria, capturando el contexto tras cada prefijo. Esta prueba '
           'nativa de prefijos no es todavía una ejecución de TF/DRx/#DB en Windows 2000.', '',
           'La copia nueva depende del XOR precedente: entrar directamente en MOV con '
           'la mitad alta de ECX distinta de cero distingue ambas versiones. No hay '
           'entradas directas/exportadas/relocadas conocidas en el interior; sigue pendiente '
           'la admisión completa de entradas indirectas y referencias sin relocación.', '',
           '## Tiempo medido', '',
           '| CPU emulada | Ticks PIT originales | Ticks MOVZX | Ciclos emulados ahorrados por ejecución |',
           '|---|---|---|---|']
    for r in rows:lines.append('| %s | %.1f | %.1f | %.3f |'%(r['cpu'],r['old_median_ticks'],r['new_median_ticks'],r['emulated_cycles_saved_per_iteration']))
    lines += ['', 'Cada CPU tiene 16 muestras alternadas de 80.000 ejecuciones. Se verificaron '
              'las firmas de CPU y resultados iguales. El bucle usa EBX, porque el candidato '
              'modifica ECX. Son tiempos del intérprete de 86Box 5.2 en RAM, sin Windows y '
              'sin BIOS de placa; no son mediciones en hardware físico ni una mejora global '
              'de Windows 2000.', '',
              '## Dictamen', '',
              'Un candidato viable para preparar integración exclusiva en 386. La misma '
              'transformación no se aplica directamente a los dos sitios del kernel ni '
              'a la máscara de signo de MSVCRT. Quedan la admisión completa de entradas, '
              'la selección de CPU y las pruebas de excepciones/depuración y reanudación '
              'dentro de Windows 2000. No se modificaron ISO ni VM existentes.', '',
              'La primera ejecución de las pruebas de tiempo fue denegada por el sandbox. '
              'La primera repetición autorizada usó una copia de 86Box sin ROM auxiliares '
              'y no inició la CPU; ambas series fallidas se conservaron. Los resultados '
              'válidos son únicamente los de retry2, con la instalación completa de 86Box '
              'y cuatro VM de ROM creadas para este ensayo.', '']
    (OUT/'RESULTADO-ES.md').write_text('\n'.join(lines),encoding='utf-8')
    print(json.dumps(rows,indent=2))


if __name__=='__main__':
    mode=sys.argv[1] if len(sys.argv)>1 else 'validate'
    if mode=='validate':semantic();native();bench_module().build()
    elif mode=='run':run_bench(sys.argv[2])
    elif mode=='summarize':summarize()
