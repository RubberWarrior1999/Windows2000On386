"""Protect the independently observed Am386 Explorer milestone, never a live disk."""
import hashlib,json,shutil,subprocess,sys,time
from pathlib import Path
from recover_windows_v57x import R,locked_copy
from investigate_boot_v58 import OUT
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def main():
    label='v58-am386-chs-extended-long';case=OUT/'windows/am386-chs-extended-long';source=case/'vm';evidence=R/'reports'/label;dest=OUT/'protected-am386-explorer';deadline=time.monotonic()+360
    # The runner freezes RAM, stops its exact child, then closes the disk and
    # writes this result. Never race a running emulator's disk or CMOS writes.
    while not (case/'result.json').exists():
        if time.monotonic()>deadline:raise TimeoutError('Private test still active; protected source not touched')
        time.sleep(1)
    result=json.loads((case/'result.json').read_text());assert result['stopped_snapshot'] and any(p['name'].lower()=='explorer.exe' for p in result['processes'])
    p=subprocess.run([sys.executable,str(R/'inspect_vga_sessions_v58.py'),label],capture_output=True,text=True,creationflags=0x08000000);assert p.returncode==0,p.stderr
    sessions=OUT/'runtime'/(label+'-VGA-sessions.json');v=json.loads(sessions.read_text());assert v['frozen']
    simultaneous=any(s['state']==[1,1,3,1] and s['all_thirteen_match'] and all(x['flag']==1 for x in s['sites']) for s in v['session_observations'])
    prior=OUT/'runtime/v58-am386-chs-extended-VGA-sessions.json';previous=json.loads(prior.read_text());assert previous['frozen'] and previous['all_thirteen_match'] and any(s['state']==[1,1,3,1] for s in previous['session_observations'])
    dest.mkdir(exist_ok=False);digest=locked_copy(source/'disk.img',dest/'disk.img');shutil.copyfile(source/'86box.cfg',dest/'86box.cfg');shutil.copytree(source/'nvr',dest/'nvr')
    for p,name in [(case/'result.json','observed-result.json'),(case/'plan.json','source-plan.json'),(sessions,'VGA-sessions.json'),(evidence/'guest-ram.bin','observed-guest-ram.bin')]:shutil.copyfile(p,dest/name)
    shutil.copyfile(prior,dest/'prior-boot-VGA13-evidence.json')
    records=[dict(path=str(p),relative=p.relative_to(dest).as_posix(),sha256=sha(p),bytes=p.stat().st_size) for p in dest.rglob('*') if p.is_file()]
    checkpoint=dict(status='PROTECTED_AM386_EXPLORER_WITH_EXPLICIT_VGA_EVIDENCE_SCOPE',disk=str(dest/'disk.img'),disk_sha256=digest,files=records,CPU='Am386 DX-40',VGA_state_observed_in_prior_boot=[1,1,3,1],active_VGA_sites_observed_in_prior_boot=13,VGA13_and_Explorer_same_capture_verified=simultaneous,source=str(source),Explorer_observed=True,source_test_seconds=result['elapsed_seconds'],graphics_log=result.get('guest_logs',{}),
      capture='Disk closed after a frozen emulator capture and termination; equivalent to a power-cut checkpoint, not a clean Windows shutdown or a resumable whole-machine saved state',
      RAM_is_observational_only=True,cold_recovery_revalidated=False,long_term_stability_certified=False,strict_reference=False,ISO_changed=False,production_promoted=False)
    (dest/'checkpoint.json').write_text(json.dumps(checkpoint,indent=2))
    (dest/'RECUPERACION.txt').write_text('Hito experimental independiente: Am386 DX-40 alcanzó Explorer. Se conserva por separado la evidencia del arranque previo con estado VGA [1,1,3,1] y trece sitios e indicadores activados. La captura final larga no contiene el stub completo residente: no se presenta esa ausencia como desactivación ni como verificación simultánea de los trece sitios.\n\nNo adjuntar este disco protegido a un emulador. Verificar checkpoint.json y copiar disk.img, 86box.cfg y nvr a una carpeta nueva. Arrancar únicamente la copia con el ejecutable 86Box SHA256 3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9 y un escritorio privado nunca activado. observed-guest-ram.bin solo documenta el hito; no es una suspensión reanudable. La captura de disco procede de una parada del emulador, no de un apagado limpio de Windows; la recuperación por arranque en frío debe verificarse sobre una copia. No constituye certificación de estabilidad. Las ISO y la referencia Strict anterior se conservan.\n',encoding='utf-8')
    for p in dest.rglob('*'):
        if p.is_file():p.chmod(0o444)
    assert sha(dest/'disk.img')==digest
    print('PROTECTED AM386 EXPLORER CHECKPOINT',digest,'prior VGA13 evidence retained; simultaneous final capture',simultaneous,'stability not certified',flush=True)
if __name__=='__main__':main()
