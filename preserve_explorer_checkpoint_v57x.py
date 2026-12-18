"""Hash and seal the experimental Explorer checkpoint; never boot it directly."""
import hashlib,json,stat
from pathlib import Path
from recover_windows_v57x import R,O,FAT16
def sha(path):
    with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def main():
    root=O/'native-functional-baseline';disk=root/'disk.img';expected='9f099c52b270aab6ddb5ecd45c0ba970f58f82715cba0053461e480afe268ec6'
    assert sha(disk)==expected
    inputs=[root/'86box.cfg',*sorted((root/'nvr').glob('*'))];files=[dict(path=str(p),sha256=sha(p),bytes=p.stat().st_size) for p in inputs if p.is_file()]
    fs=FAT16(disk);components=[]
    try:
        for name in ['/BOOT.INI','/WINNT.1/SYSTEM32/NTOSKRNL.EXE','/WINNT.1/SYSTEM32/HAL.DLL','/WINNT.1/SYSTEM32/WIN32K.SYS','/WINNT.1/SYSTEM32/VGA.DLL','/WINNT.1/SYSTEM32/DRIVERS/VIDEOPRT.SYS','/WINNT.1/SYSTEM32/KERNEL32.DLL','/WINNT.1/SYSTEM32/NTDLL.DLL','/WINNT.1/SYSTEM32/CONFIG/SYSTEM']:
            raw=fs.content(name);components.append(dict(guest_path=name,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()))
    finally:fs.close()
    evidence=R/'reports/v57x-recovery-nativegraphics13/result.json';observed=json.loads(evidence.read_text())
    assert any(p['name'].lower()=='explorer.exe' for p in observed['processes']) and observed['bugcheck'][0]=='0x0'
    emulator=R.parent/'nt4-386-audit/emulator52/86Box.exe'
    manifest=dict(status='EXPLORER_OBSERVED_EXPERIMENTAL_CHECKPOINT',disk=str(disk),disk_sha256=expected,disk_bytes=disk.stat().st_size,
        files=files,components=components,emulator=dict(path=str(emulator),sha256=sha(emulator)),evidence=dict(path=str(evidence),sha256=sha(evidence)),
        CPU='WinChip2A233 recovery control only',board='m5ata',RAM_MiB=128,ISO_attached=False,
        graphics='Same-build original WIN32K/VGA/VIDEOPRT',kernel='Private header-only resource/code/stats split; original diagnostic',
        Explorer_observation_seconds=observed['logon_subsystem_observed_seconds'],application_probe_completed=False,
        stability_certified=False,target_386_486_performance_certified=False,strict_reference=False,production_promoted=False)
    (root/'checkpoint.json').write_text(json.dumps(manifest,indent=2));disk.chmod(stat.S_IREAD)
    text='''# Punto de control experimental con Explorer

No es una referencia estricta ni una variante promovida. Se observó Explorer
con el modelo WinChip2A233, placa m5ata, 128 MiB y los componentes gráficos
originales. La observación posterior al inicio de sesión fue de 30 segundos;
no acredita todavía pruebas de aplicaciones, estabilidad ni rendimiento 386/486.

## Recuperación

1. Verificar cada SHA-256 de `checkpoint.json`, incluido `disk.img` y 86Box.
2. Crear una carpeta nueva de laboratorio. Copiar `disk.img`, `86box.cfg` y
   `nvr/` a esa carpeta; hacer escribible únicamente la copia del disco.
3. Mantener la configuración completa: WinChip2A233, m5ata, 128 MiB,
   CL-GD5434 ISA, disco IDE primario, geometría 63/16/4390. No conectar ISO.
4. Ejecutar exclusivamente la copia mediante el arnés privado invisible de
   este proyecto. Nunca arrancar el disco de este punto de control directamente.
5. Comparar el arranque con `reports/v57x-recovery-nativegraphics13/result.json`:
   System, smss, csrss, winlogon, services, lsass y Explorer; bugcheck cero.
6. Para cada bisección o A/B, comenzar con otra copia de este mismo estado.
   Registrar los hashes de los componentes sustituidos y todos los resultados.

El núcleo conserva las instrucciones y los datos anteriores, con una
separación experimental de sus secciones de recursos/código/estadísticas.
El reinicio automático por bugcheck está desactivado solo en este laboratorio.
Las referencias estrictas, el disco retenido anterior y las ISO permanecen
fuera de este procedimiento. Las rutas absolutas y hashes están en el manifiesto.
'''
    (root/'RECUPERACION.md').write_text(text,encoding='utf-8');print('EXPLORER CHECKPOINT SEALED',expected,flush=True)
    print('KERNEL32',next(x['sha256'] for x in components if x['guest_path'].endswith('/KERNEL32.DLL')),flush=True)
if __name__=='__main__':main()
