"""Additive attestation of the frozen RAM+pagefile milestone; no image writes."""
import hashlib,json,shutil
from pathlib import Path
from recover_windows_v57x import R,FAT16
from investigate_boot_v58 import OUT
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def main():
    dest=OUT/'protected-am386-explorer';checkpoint=json.loads((dest/'checkpoint.json').read_text());assert sha(dest/'disk.img')==checkpoint['disk_sha256']
    runtime=OUT/'runtime/v58-am386-chs-extended-long-VGA-sessions.json';v=json.loads(runtime.read_text());observed=json.loads((dest/'observed-result.json').read_text())
    assert any(x['name'].lower()=='explorer.exe' for x in observed['processes']) and observed['stopped_snapshot']
    assert v['frozen'] and any(s['state']==[1,1,3,1] and s['all_thirteen_match'] and all(x['flag']==1 for x in s['sites']) for s in v['session_observations'])
    assert sha(dest/'observed-guest-ram.bin')==sha(R/'reports/v58-am386-chs-extended-long/guest-ram.bin')
    fs=FAT16(dest/'disk.img')
    try:pagefile=fs.content('/PAGEFILE.SYS')
    finally:fs.close()
    assert hashlib.sha256(pagefile).hexdigest()==v['pagefile_sha256']
    copy=dest/'VGA-verified-RAM-pagefile.json';assert not copy.exists();shutil.copyfile(runtime,copy)
    result=dict(status='VERIFIED_AM386_EXPLORER_VGA13_SAME_FROZEN_CAPTURE',checkpoint_creation_record_SHA256=sha(dest/'checkpoint.json'),disk_SHA256=checkpoint['disk_sha256'],RAM_SHA256=sha(dest/'observed-guest-ram.bin'),VGA_attestation_SHA256=sha(copy),VGA_state=[1,1,3,1],active_VGA_sites=13,Explorer=True,simultaneous_capture=True,
      previous_missing_data_resolved='Exact known VGA stub and its state reside in pagefile0; recovered through nonprototype/nontransition software PTE. Site bytes and flags checked in the same frozen capture.',
      protected_disk_modified=False,clean_shutdown=False,cold_boot_recovery_certified=False,graphics_test_complete=False,long_term_stability_certified=False,ISO_changed=False)
    target=dest/'MILESTONE-VERIFIED.json';assert not target.exists();target.write_text(json.dumps(result,indent=2));target.chmod(0o444);copy.chmod(0o444)
    note=dest/'RECUPERACION-VERIFICADA.txt';note.write_text('La comprobación simultánea pendiente en checkpoint.json queda resuelta por MILESTONE-VERIFIED.json y VGA-verified-RAM-pagefile.json. El registro de creación original se conserva intacto. El mismo disco y la misma captura congelada acreditan Explorer, [1,1,3,1] y los trece sitios VGA activos. El estado paginado se recuperó del PAGEFILE.SYS de ese disco mediante el PTE software; no se ejecutó ni modificó código para forzar residencia.\n\nSeguir RECUPERACION.txt para copiar y arrancar una copia independiente. El disco protegido no se adjunta nunca. La captura equivale a una parada del emulador, no a un apagado limpio ni a una suspensión reanudable. No acredita estabilidad prolongada.\n',encoding='utf-8');note.chmod(0o444)
    print(result['status'],checkpoint['disk_sha256'],flush=True)
if __name__=='__main__':main()
