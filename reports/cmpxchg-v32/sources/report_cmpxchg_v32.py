"""Bind v32 CMPXCHG completion, inherited evidence, offsets and media hashes."""
import json,csv,shutil
from pathlib import Path
import direct_386_backend as d
R=d.R;O=R/'installer-v32';P=R/'reports';OUT=P/'cmpxchg-v32'
def load(p):return json.loads(Path(p).read_text())
def main():
    tests=load(P/'iteration32-cmpxchg-tests.json');engine=load(P/'iteration32-block-engine-tests.json')
    assert tests['status']==engine['status']=='PASS' and d.sha((O/'ntoskrnl.exe').read_bytes())==tests['kernel_sha256']
    parent=load(P/'direct-386-v31/report.json');meta=load(O/'ntoskrnl.exe.manifest.json');proof=meta['v32_cmpxchg_completion'];new=proof['new_plan']
    OUT.mkdir(exist_ok=True)
    with (P/'direct-386-v31/offsets.csv').open(encoding='utf-8-sig',newline='') as f:reader=csv.DictReader(f);fields=reader.fieldnames;rows=list(reader)
    for row in rows:
        if row['module']=='ntoskrnl.exe':row['output_sha256']=tests['kernel_sha256']
    rows.append(dict(module='ntoskrnl.exe',source_sha256=meta['config']['sha'],output_sha256=tests['kernel_sha256'],operation='cmpxchg',instruction_rva='0xde000',original_bytes='0fb111',
       detour_rva=hex(new['rva']),detour_size=new['patch_size'],helper_rva=hex(new['thunk_rva']),implementation='direct block: CMPXCHG followed by read-only memory CMP',
       proof='Exact six-byte window; deferred memory commit; flags/GPR/IF differential tests',relocations='',cpu='Family 3 / uniprocessor; native original on family >= 4'))
    with (OUT/'offsets.csv').open('w',encoding='utf-8-sig',newline='') as f:writer=csv.DictWriter(f,fieldnames=fields);writer.writeheader();writer.writerows(rows)
    remaining=[x for x in parent['remaining_exception_sites'] if not(x['module']=='ntoskrnl.exe' and x['rva']==0xde000)]
    report=dict(status='OFFLINE_TESTED_EXPERIMENTAL',iteration=32,kernel_sha256=tests['kernel_sha256'],
       cmpxchg_direct_sites=241,lock_cmpxchg_sites=67,unlocked_cmpxchg_sites=174,all_validated_privileged_cmpxchg_direct=True,
       operand_scope='Validated 32-bit memory CMPXCHG in the two exact kernels and driver catalog; user-mode CMPXCHG policy unchanged',
       implementation='PUSHFD/CLI, checked compare and conditional moves/branches, failed-comparison EAX and memory writeback, saved flags and original IF restored with POPFD; no unconditional STI',
       cpu_selection='Windows family-3 and one processor, selected at kernel/driver initialization; no per-operation CPUID/family check; family 4+ retains native instructions',
       new_tests=tests['cases']+engine['cases'],new_test_reports=[str(P/'iteration32-cmpxchg-tests.json'),str(P/'iteration32-block-engine-tests.json')],
       inherited_v31_evidence=dict(path=str(P/'direct-386-v31/report.json'),cases=parent['total_cases'],basis='Exact identical MP kernel, drivers and NTDLL; UP #UD/#PF code, old helpers, stats and relocations byte-identical, proven delta ranges'),
       delta_proof=proof,remaining_exception_sites=remaining,remaining_site_scope='Two XADD instruction windows at code-page boundaries retain the original exception route',
       unchanged_features=dict(privileged_bswap_sites=342,user_bswap_sites=3,native_add_dead_xadd_sites=27,original_windows_cx8_selection=True),
       memory_scope='Single processor and admitted ordinary RAM; CLI is not a multiprocessor replacement for bus LOCK',
       limits='Instruction emulation with modeled PTEs/IF checks; hardware IRQ delivery and NMI not modeled; no live boot/fresh installation validated',vm_modified=False)
    iso=P/'iteration32-iso.json'
    if iso.exists():report['iso']=load(iso)
    (OUT/'report.json').write_text(json.dumps(report,indent=2)+'\n')
    (OUT/'notes.html').write_text(f'''<!doctype html><meta charset="utf-8"><title>CMPXCHG v32</title><style>body{{font:17px/1.6 system-ui;max-width:850px;margin:40px auto;padding:20px}}code{{background:#eef;padding:2px 5px}}</style>
<h1>CMPXCHG directo / direct CMPXCHG — v32</h1>
<h2>Español</h2><p>Los 241 sitios privilegiados validados de CMPXCHG tienen ruta 386 directa: 67 con LOCK y 174 sin LOCK. Se completó el último caso del kernel UP, RVA <code>0xDE000</code>, admitiendo la comparación de memoria de solo lectura que lo sigue.</p>
<p>La expansión usa comparación, saltos condicionales y movimientos, manteniendo EAX, flags y la escritura del valor anterior cuando falla CMPXCHG. Ambas variantes protegen la secuencia con CLI: una interrupción ordinaria tampoco puede dividir una instrucción CMPXCHG sin LOCK en dos mitades. POPFD restaura el IF anterior; un STI incondicional sería incorrecto si las interrupciones ya estaban desactivadas.</p>
<p>La selección se realiza al iniciar/cargar para familia 3 y un procesador. En 486 y superiores permanecen las instrucciones nativas. CLI no sustituye LOCK entre procesadores. Las guardas de permisos, COW, página, memoria ordinaria y el regreso al manejador conservan los casos no admitidos. CMPXCHG de modo usuario mantiene su política anterior.</p>
<p>Pasaron {report['new_tests']} pruebas nuevas, además de la evidencia heredada de v31 con comprobación de hashes y del cambio limitado del kernel UP. Los dos sitios que permanecen en el manejador son XADD, no CMPXCHG. Se conservaron los 342 BSWAP privilegiados directos, los tres de NTDLL, las 27 sustituciones XADD/ADD y la selección CX8 de Windows.</p>
<p><b>Experimental: falta validar el arranque y una instalación nueva.</b> La VM y la ISO v31 permanecen intactas. La ISO v32 cambia el kernel UP principal y su copia de SP4.CAB; conserva los demás archivos, los catálogos y SFC originales. Las pruebas no modelan entrega real de IRQ ni NMI.</p>
<h2>English</h2><p>All 241 validated privileged 32-bit memory CMPXCHG sites have direct 386 routes: 67 locked and 174 unlocked. UP RVA 0xDE000 was completed by supporting its following read-only memory comparison. Checked compare/branch/move sequences preserve EAX, arithmetic flags and failed-comparison writeback.</p>
<p>Both variants mask ordinary interrupts while the expanded sequence executes. POPFD restores the caller's prior IF, rather than unconditionally enabling interrupts. Initialization selects family 3 and one processor; family 4+ retains native instructions. CLI is not a substitute for bus LOCK on SMP. User-mode CMPXCHG policy is unchanged.</p>
<p>{report['new_tests']} new tests passed. Inherited v31 evidence is bound by exact-image hashes and a restricted UP delta: old exception handlers/helpers, stats and relocations stay identical. Two boundary XADD sites retain exception handling. The VM and v31 ISO remain untouched. Live boot, fresh installation, hardware IRQ delivery and NMI are not validated.</p>
<p><a href="offsets.csv">Offsets / instrucciones / hashes</a> · <a href="report.json">Complete evidence / evidencia completa</a></p>''',encoding='utf8')
    snapshots=OUT/'sources';snapshots.mkdir(exist_ok=True)
    files=('build_cmpxchg_v32.py','test_cmpxchg_v32.py','build_cmpxchg_iso_v32.py','report_cmpxchg_v32.py','rewrite_blocks_386.py','test_rewrite_blocks_386.py','pe_append_386.py')
    for name in files:shutil.copyfile(R/name,snapshots/name)
    (OUT/'source-hashes.json').write_text(json.dumps({name:d.sha((snapshots/name).read_bytes()) for name in files},indent=2)+'\n')
    print('CMPXCHG direct 241; new tests',report['new_tests'],'remaining XADD',len(remaining),flush=True)
if __name__=='__main__':main()
