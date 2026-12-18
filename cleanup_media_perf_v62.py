"""Windows 2000 cleanup authorized on 2026-12-05; preserve functional Am386 v62.

Prepare verifies full RAW identities, reconstructs CAS streams, verifies all ISO
recovery records, and writes recovery documentation before execute can delete.
No recursive removal, emulator termination, or changes to other OS projects.
"""
import argparse
import ctypes as C
from ctypes import wintypes as W
import hashlib
import importlib.util
import json
import msvcrt
import os
from pathlib import Path
import shutil
import subprocess
import time
import zipfile

from perf_storage_v59 import R, OUT, allocation, locked_read, materialize, sha, verify_manifest

STAGE = R / 'documentation/maintenance-20261205-v62-cleanup'
KEEP = OUT / 'windows/v62-native-resume/vm/disk.img'
KEEP_SHA = '71bd4ea06c53a3ea1a15dc2a3d25f5565853a21fe7e484c7ee5938adee266ba3'
ISO = R.parent / 'Windows 2000 - 386 installer v43 experimental.iso'
ISO_SHA = 'b7b54cff46ba4a757c3f65923e67b9084da9a66931fd0697750c20883269493e'
PIN = OUT / 'windows/am386-combined-resume/PINNED-PERSISTENCE.json'
SUFFIXES = ('.img', '.iso', '.vhd', '.vhdx', '.qcow2', '.vdi', '.vmdk', '.hdd')
NEW_CASES = ['v60-native-aligned', 'v60-ntdll-trace', 'v62-component-pilot',
             'v62-native-resume', *['v62-pilots-r'+str(n) for n in range(2, 7)]]
OLD_CASES = ['am386-combined-resume', 'am386-sfc-trace-long', 'am386-sfc-trace-r2',
             'am386-source-aligned-reboots', 'dx2-sp3g-setup-bios-save',
             'dx2-sp3g-f1-resume', 'dx2-sp3g-cold-drive-initialized',
             'dx2-4dps-observe-registers', 'dx2-4dps-observe-ports',
             'dx2-4dps-observe-ports-r2', 'dx2-4dps-observe-ports-r3']


def write_json(path, value):
    with path.open('x', encoding='utf-8') as f:
        json.dump(value, f, indent=2, ensure_ascii=False)
        f.write('\n'); f.flush(); os.fsync(f.fileno())


def images():
    args = ['rg', '--files', '--hidden']
    for suffix in SUFFIXES:
        args += ['-g', '*'+suffix]
    result = subprocess.run(args, cwd=R, capture_output=True, text=True,
                            creationflags=0x08000000)
    if result.returncode not in (0, 1):
        raise RuntimeError(result.stderr)
    paths = sorted((R/p).resolve() for p in result.stdout.splitlines())
    assert all(p.is_relative_to(R.resolve()) for p in paths)
    return paths


def scoped_sources():
    result = []
    for case in NEW_CASES:
        result.append((case, OUT/'windows'/case/'vm/disk.img',
                       [OUT/(case+'-disk-CAS.json')]))
    for case in OLD_CASES:
        folder = OUT/'windows'/case
        manifests = ([folder/('boot0'+str(n))/'disk-CAS.json' for n in (1, 2, 3)]
                     if case == 'am386-source-aligned-reboots' else
                     [folder/'disk-CAS.json', folder/'deduplicated-storage-v59.json'])
        result.append((case, folder/'vm/disk.img', manifests))
    result.append(('protected-am386-explorer',
                   R/'reports/performance-v58/protected-am386-explorer/disk.img',
                   [OUT/'storage/am386-checkpoint.json']))
    return result


def verify_isos():
    source = R/'documentation/maintenance-20261203/iso_recovery.py'
    spec = importlib.util.spec_from_file_location('iso_recovery_v62_cleanup', source)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    manifest = json.loads((module.PACK/'manifest.json').read_text(encoding='utf-8'))
    rows = []
    with locked_read(ISO) as base:
        assert hashlib.file_digest(base, 'sha256').hexdigest() == ISO_SHA
        for row in manifest['records']:
            archive = module.PACK/row['archive']
            assert sha(archive) == row['archive_sha256']
            checked = module.emit(base if row['kind'] != 'base' else None, row, lambda b: None)
            rows.append(dict(revision=row['revision'], **checked,
                             archive=str(archive), archive_SHA256=sha(archive)))
            print('ISO_RECOVERY_VERIFIED', row['revision'], flush=True)
    return dict(records=rows, independent_compressed_base_verified=True,
                recovery_tool_SHA256=sha(source), manifest_SHA256=sha(module.PACK/'manifest.json'))


def guide(plan):
    here = str(STAGE)
    recovery = str(R/'documentation/maintenance-20261203/iso_recovery.py')
    script = str(Path(__file__).resolve())
    text = f'''# Recuperación y limpieza de Windows 2000 Performance v62

Decisión explícita del usuario del 5 de diciembre de 2026: conservar un único
disco RAW, el checkpoint funcional Am386 v62, aunque r6 sea un ensayo más reciente.
Esta decisión sustituye la retención RAW de v58 y de la evidencia v59 de NTOSKRNL
v19. Sus estados exactos siguen recuperables desde CAS; no se borran sus pruebas.

## Medios conservados

| Medio | Ruta | SHA-256 |
|---|---|---|
| ISO vigente v43 | `{ISO}` | `{ISO_SHA}` |
| Checkpoint funcional Am386 v62 | `{KEEP}` | `{KEEP_SHA}` |

La única ISO de Windows 2000 presente al iniciar esta limpieza ya era v43.
No existe una ISO promovida v62. El checkpoint v62 es un hito funcional con
gráficos/aplicaciones PASS y trece sitios VGA, no una certificación completa de
estabilidad: no acredita apagado limpio ni SFC inicializado antes de la carga.
No se cambian sus bytes, Strict, los componentes fuente ni medios de otros sistemas.

## Regenerar una ISO ante una regresión

Python estándar, sin red, invitado ni QEMU. Conservar juntos el script
`documentation/maintenance-20261203/iso_recovery.py` y todo su directorio `recovery`.
La base v43 comprimida es independiente de la ISO activa; las otras revisiones
se recuperan mediante deltas de sectores. Esta limpieza verifica nuevamente
los archivos comprimidos y la reconstrucción completa por tamaño y SHA-256.

```powershell
python '{recovery}' list
python '{recovery}' verify --revision 42
python '{recovery}' restore --revision 42 --output 'C:\\Users\\user\\Downloads\\Windows2000-regeneradas\\Windows 2000 v42 recuperada.iso'
Get-FileHash -Algorithm SHA256 -LiteralPath 'C:\\Users\\user\\Downloads\\Windows2000-regeneradas\\Windows 2000 v42 recuperada.iso'
```

Para recuperar la vigente, utilizar `--revision 43` y una ruta de salida nueva.
Nunca sobrescribir la ISO vigente. Revisiones de recuperación exacta disponibles:
26, 31, 32, 33, 34, 35, 38, 39, 40, 41, 42 y 43. Las v1–v25 ya faltaban antes
del archivo original y su recuperación exacta no está certificada. No inventar
medios para revisiones experimentales que nunca produjeron una ISO.

Para construir una revisión nueva desde fuentes, consultar la guía anterior
`documentation/maintenance-20261203/REGENERACION.md`, `iso-build-lineage.json`,
`source-index.json` y `environment.json`. v43 deriva de v41, no de v42.
Los constructores históricos no son idempotentes: utilizar un entorno aislado,
restaurar los padres por hash y escribir una salida nueva. No ejecutar un
preparador antiguo sobre el checkpoint ni borrar directorios fuente para forzarlo.
Un binario reconstruido diferente requiere identidad y validación nuevas.

## Recuperar un disco retirado o clonar el checkpoint

El catálogo `plan.json` identifica cada RAW, su tamaño y SHA-256, el manifiesto
CAS exacto y su hash, y las configuraciones/NVR. Los bloques comprimidos se
conservan en `reports/performance-v59/storage/objects`; no son una caché desechable.
Conservar también `perf_storage_v59.py`, este script y `vm-sidecars.zip`.
No mover manifiestos/CAS sin adaptar sus rutas absolutas y volver a validarlos.

Ejemplo para recuperar la evidencia de persistencia de NTOSKRNL v19:

```powershell
python '{script}' verify-disk --case am386-combined-resume
python '{script}' restore-disk --case am386-combined-resume --output '{OUT}\\recovered\\v19-investigacion\\disk.img'
```

Para v58 usar `--case protected-am386-explorer`; para r6, `--case v62-pilots-r6`;
para una copia del checkpoint conservado, `--case v62-native-resume`.
Se rechazan salidas existentes; el directorio debe estar vacío. La recuperación
verifica bloques, SHA completo y lectura posterior, y copia cfg/NVR desde el
archivo verificado. La salida debe quedar bajo `reports/performance-v59`.
Reservar 2,3 GB lógicos para un RAW y al menos 2 GiB libres adicionales.

Antes de arrancar una copia: verificar su hash, revisar `hdd_01_fn` y todas las
referencias de disco/CD de su cfg para que apunten únicamente a copias independientes,
conservar geometría, CPU, placa y NVR, y usar el harness privado sin ventanas.
Las configuraciones históricas pueden apuntar a medios ya retirados; regenerarlos
explícitamente cuando sean indispensables. No ejecutar preparadores antiguos que
esperan RAW v58/v59 sin restaurarlos primero a una ruta nueva y adaptar las rutas.

## Comparación, evidencia y contabilidad

Ante una regresión, identificar primero hashes y versión, recuperar el estado
previo en una carpeta nueva y comparar bajo la misma configuración y carga.
Conservar por separado certificación funcional, persistencia en disco y atestación
del kernel en RAM. La restauración de bytes no demuestra estabilidad ni autoriza
promoción de candidatos con contratos abiertos. Conservar resultados y paquetes
de fuentes v60/v61/v62, incluida `reports/performance-v62/sources-and-results.zip`.

`iso-verification.json` contiene la verificación actual de las 12 ISO archivadas.
`plan.json` contiene las identidades de los {len(plan['disks'])} discos y su recuperación.
`removals.jsonl` registra cada retiro con hash bajo un handle exclusivo y evidencia
durable previa al borrado. `result.json` distingue bytes lógicos retirados,
asignación NTFS de esos archivos y diferencia de espacio libre del volumen
(esta última puede variar por actividad ajena). Nunca se contabilizan objetos CAS
conservados como espacio liberado. Los discos abiertos se difieren sin matar procesos.

No se borran archivos .DSK/.IMA de fuentes o controladores por su extensión.
Los medios de NT4, XP, Server 2003 y Windows 9x quedan fuera de alcance.
'''
    (STAGE/'REGENERACION-Y-LIMPIEZA.md').write_text(text, encoding='utf-8')


def prepare():
    STAGE.mkdir(parents=True, exist_ok=True)
    assert not (STAGE/'plan.json').exists(), 'Plan already prepared; do not overwrite'
    assert set(images()) == {p.resolve() for _, p, _ in scoped_sources()}, 'Unexpected media inventory'
    assert list(R.parent.glob('*2000*.iso')) == [ISO], 'Unexpected ISO inventory'
    iso_check = verify_isos()
    write_json(STAGE/'iso-verification.json', iso_check)
    disks = []; verified = {}
    with zipfile.ZipFile(STAGE/'vm-sidecars.zip', 'x', zipfile.ZIP_DEFLATED) as archive:
        for case, path, manifests in scoped_sources():
            with locked_read(path) as f:
                digest = hashlib.file_digest(f, 'sha256').hexdigest()
                length = os.fstat(f.fileno()).st_size
                choices = []
                for m in manifests:
                    if m.exists():
                        rec = json.loads(m.read_text(encoding='utf-8'))
                        if rec.get('SHA256') == digest and rec.get('bytes') == length:
                            choices.append(m)
                assert choices, f'No exact CAS for {case} {digest}; RAW retained'
                manifest = choices[0]; record = json.loads(manifest.read_text(encoding='utf-8'))
                signature = hashlib.sha256(json.dumps({k: record[k] for k in
                    ('SHA256', 'bytes', 'objects', 'chunks')}, sort_keys=True).encode()).hexdigest()
                if signature not in verified:
                    assert verify_manifest(manifest) == digest
                    verified[signature] = str(manifest)
                sidecars = []
                for side in sorted(path.parent.rglob('*')):
                    if side.is_file() and side.suffix.lower() in ('.cfg', '.nvr', '.bin'):
                        data = side.read_bytes(); name = case+'/'+side.relative_to(path.parent).as_posix()
                        archive.writestr(name, data)
                        sidecars.append(dict(path=str(side), archive_name=name,
                                             SHA256=hashlib.sha256(data).hexdigest(), bytes=len(data)))
                disks.append(dict(case=case, path=str(path.resolve()), SHA256=digest,
                    bytes=length, allocated_bytes=allocation(path), keep=path.resolve()==KEEP.resolve(),
                    manifest=str(manifest), manifest_SHA256=sha(manifest),
                    full_CAS_stream_verified=True, verification_shared_with=verified[signature],
                    sidecars=sidecars))
            print('DISK_RAW_AND_CAS_VERIFIED', case, digest, flush=True)
    with zipfile.ZipFile(STAGE/'vm-sidecars.zip') as archive:
        assert archive.testzip() is None
        for disk in disks:
            for side in disk['sidecars']:
                assert hashlib.sha256(archive.read(side['archive_name'])).hexdigest() == side['SHA256']
    assert next(x for x in disks if x['keep'])['SHA256'] == KEEP_SHA
    for name, path in [('AGENTS-before.md', R/'AGENTS.md'), ('PINNED-PERSISTENCE-before.json', PIN)]:
        with (STAGE/name).open('xb') as f:
            f.write(path.read_bytes())
    plan = dict(date='2026-12-05', scope='Only the 21 inventoried Windows 2000 RAWs',
        choice='Keep functional Am386 v62, not newer r6', keep_disk=str(KEEP),
        keep_disk_SHA256=KEEP_SHA, keep_ISO=str(ISO), keep_ISO_SHA256=ISO_SHA,
        disks=disks, sidecars_archive_SHA256=sha(STAGE/'vm-sidecars.zip'),
        iso_verification_SHA256=sha(STAGE/'iso-verification.json'),
        strict_sources_reports_and_other_OS_untouched=True)
    write_json(STAGE/'plan.json', plan)
    guide(plan)
    write_json(STAGE/'ready.json', dict(plan_SHA256=sha(STAGE/'plan.json'),
        guide_SHA256=sha(STAGE/'REGENERACION-Y-LIMPIEZA.md'),
        cleanup_script_SHA256=sha(Path(__file__))))
    print('PREPARED_NO_RAW_DELETED', len(disks), flush=True)


def load_plan():
    ready = json.loads((STAGE/'ready.json').read_text(encoding='utf-8'))
    assert sha(STAGE/'plan.json') == ready['plan_SHA256']
    assert sha(STAGE/'REGENERACION-Y-LIMPIEZA.md') == ready['guide_SHA256']
    assert sha(Path(__file__)) == ready['cleanup_script_SHA256']
    plan = json.loads((STAGE/'plan.json').read_text(encoding='utf-8'))
    assert sha(STAGE/'vm-sidecars.zip') == plan['sidecars_archive_SHA256']
    assert sha(STAGE/'iso-verification.json') == plan['iso_verification_SHA256']
    assert {Path(d['path']).resolve() for d in plan['disks']} == {p.resolve() for _, p, _ in scoped_sources()}
    return plan


def update_retention():
    agents = R/'AGENTS.md'
    heading = 'Actualización de limpieza v62 confirmada por el usuario, 5 de diciembre de 2026:'
    text = agents.read_text(encoding='utf-8')
    if heading not in text:
        text += '\n'+heading+' conservar como único RAW el checkpoint funcional '
        text += '`reports/performance-v59/windows/v62-native-resume/vm/disk.img`, SHA-256 `'+KEEP_SHA+'`'
        text += ', y la ISO vigente v43. Esta elección posterior sustituye la retención RAW de v58 y '
        text += 'del marcador de persistencia v59. Se conservan CAS verificados, cfg/NVR y evidencias '
        text += 'para recuperar ambos en rutas nuevas; Strict y las fuentes no cambian. Consultar '
        text += '`documentation/maintenance-20261205-v62-cleanup/REGENERACION-Y-LIMPIEZA.md` y `plan.json` '
        text += 'antes de ejecutar preparadores que esperen los RAW retirados. No recrearlos automáticamente.\n'
        agents.write_text(text, encoding='utf-8')
    pin = json.loads(PIN.read_text(encoding='utf-8'))
    pin.update(raw_disk_retirement_allowed=True,
        later_user_choice='Keep only functional Am386 v62 RAW; retain v59 evidence losslessly in CAS',
        recovery_manifest=str(OUT/'windows/am386-combined-resume/deduplicated-storage-v59.json'),
        superseded_RAW_retention_date='2026-12-05', evidence_preservation_required=True)
    PIN.write_text(json.dumps(pin, indent=2)+'\n', encoding='utf-8')


def execute():
    plan = load_plan()
    assert sha(KEEP) == KEEP_SHA and sha(ISO) == ISO_SHA
    update_retention()
    kernel = C.WinDLL('kernel32', use_last_error=True)
    kernel.CreateFileW.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, C.c_void_p, W.DWORD, W.DWORD, W.HANDLE]
    kernel.CreateFileW.restype = W.HANDLE
    kernel.CloseHandle.argtypes = [W.HANDLE]
    kernel.SetFileInformationByHandle.argtypes = [W.HANDLE, C.c_int, C.c_void_p, W.DWORD]
    removed = []; deferred = []; before = shutil.disk_usage(R).free
    with (STAGE/'removals.jsonl').open('a', encoding='utf-8') as log:
        def journal(row):
            log.write(json.dumps(row)+'\n'); log.flush(); os.fsync(log.fileno())
        for disk in plan['disks']:
            path = Path(disk['path']).resolve()
            if disk['keep'] or not path.exists():
                continue
            assert path.is_relative_to(R.resolve()) and path.name == 'disk.img'
            assert path != KEEP.resolve() and not os.path.samefile(path, KEEP)
            assert not os.path.samefile(path, ISO)
            assert disk['full_CAS_stream_verified']
            assert sha(Path(disk['manifest'])) == disk['manifest_SHA256']
            # First exclude readers/writers before changing an old read-only flag.
            guard = kernel.CreateFileW(str(path), 0x80000000, 0, None, 3, 0, None)
            if guard in (None, C.c_void_p(-1).value):
                deferred.append(dict(path=str(path), winerror=C.get_last_error(), reason='Busy or inaccessible; retained'))
                continue
            kernel.CloseHandle(guard)
            previous_mode = path.stat().st_mode
            path.chmod(0o666)
            handle = kernel.CreateFileW(str(path), 0x80010000, 0, None, 3, 0, None)
            if handle in (None, C.c_void_p(-1).value):
                error = C.get_last_error(); path.chmod(previous_mode)
                deferred.append(dict(path=str(path), winerror=error, reason='Exclusive delete handle unavailable; retained'))
                continue
            try:
                fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
            except BaseException:
                kernel.CloseHandle(handle); path.chmod(previous_mode); raise
            deletion_set = False
            try:
                with os.fdopen(fd, 'rb') as f:
                    digest = hashlib.file_digest(f, 'sha256').hexdigest()
                    length = os.fstat(f.fileno()).st_size
                    assert digest == disk['SHA256'] and length == disk['bytes'], 'RAW changed since verification; retained'
                    row = dict(path=str(path), case=disk['case'], SHA256=digest,
                        bytes=length, allocated_bytes=allocation(path), manifest=disk['manifest'],
                        manifest_SHA256=disk['manifest_SHA256'], time=time.time(),
                        phase='VERIFIED_BEFORE_REMOVAL', exclusive_handle=True,
                        plan_SHA256=sha(STAGE/'plan.json'), guide_SHA256=sha(STAGE/'REGENERACION-Y-LIMPIEZA.md'))
                    journal(row)
                    delete = W.BOOL(True)
                    if not kernel.SetFileInformationByHandle(handle, 4, C.byref(delete), C.sizeof(delete)):
                        raise OSError(C.get_last_error(), 'Deletion failed; RAW retained')
                    deletion_set = True
                assert not path.exists()
                row = dict(row, phase='REMOVED'); journal(row); removed.append(row)
                print('REMOVED_RECOVERABLE_RAW', disk['case'], flush=True)
            finally:
                if not deletion_set and path.exists():
                    path.chmod(previous_mode)
    remaining = images()
    assert sha(KEEP) == KEEP_SHA and sha(ISO) == ISO_SHA
    report = dict(removed_this_pass=len(removed), removed=removed, deferred=deferred,
        logical_bytes_removed=sum(d['bytes'] for d in removed),
        allocated_bytes_of_removed_files=sum(d['allocated_bytes'] for d in removed),
        free_before=before, free_after=shutil.disk_usage(R).free,
        volume_free_delta_may_include_other_activity=True,
        remaining_project_images=[str(p) for p in remaining],
        remaining_Windows2000_ISOs=[str(p) for p in R.parent.glob('*2000*.iso')],
        one_disk_one_ISO=remaining == [KEEP.resolve()] and list(R.parent.glob('*2000*.iso')) == [ISO],
        keep_disk_SHA256=KEEP_SHA, keep_ISO_SHA256=ISO_SHA,
        strict_binaries_sources_CAS_and_other_projects_modified=False)
    destination = STAGE/'result.json'
    if destination.exists():
        destination = STAGE/('result-'+str(time.time_ns())+'.json')
    write_json(destination, report)
    print(json.dumps({k: v for k, v in report.items() if k != 'removed'}, indent=2), flush=True)


def recover(case, output=None):
    plan = load_plan(); disk = next(d for d in plan['disks'] if d['case'] == case)
    assert sha(Path(disk['manifest'])) == disk['manifest_SHA256']
    assert verify_manifest(disk['manifest']) == disk['SHA256']
    if output is None:
        print('PASS', case, disk['SHA256']); return
    output = output.resolve()
    assert output.is_relative_to(OUT.resolve()) and not output.exists()
    assert not output.parent.exists() or not any(output.parent.iterdir()), 'Use a new empty directory'
    with zipfile.ZipFile(STAGE/'vm-sidecars.zip') as archive:
        contents = []
        for row in disk['sidecars']:
            rel = Path(row['archive_name']).relative_to(case)
            target = (output.parent/rel).resolve()
            assert target.is_relative_to(output.parent) and target != output
            data = archive.read(row['archive_name'])
            assert hashlib.sha256(data).hexdigest() == row['SHA256']
            contents.append((target, data))
    report = materialize(disk['manifest'], output)
    for target, data in contents:
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open('xb') as f:
            f.write(data)
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['prepare', 'execute', 'verify-disk', 'restore-disk'])
    parser.add_argument('--case'); parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.command == 'prepare':
        prepare()
    elif args.command == 'execute':
        execute()
    else:
        if not args.case or (args.command == 'restore-disk' and args.output is None):
            parser.error('--case and, for restore-disk, --output are required')
        recover(args.case, args.output if args.command == 'restore-disk' else None)
