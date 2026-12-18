"""Short original-only confirmation over the retained run17 disk, no replay."""
import json
import subprocess
from pathlib import Path
from build_checkpoint_probes_v58 import build
from v67_common import OUT,R,admit,sha


def main():
    folder=OUT/'native-after-math';assert not folder.exists();admit(16<<20);folder.mkdir()
    parent=OUT/'original-boot/run17/functional-result-with-host-certificate-limitation.json'
    result=json.loads(parent.read_text())
    assert result['all_three_variants_pass'] and result['post_close_volume_clean'] and result['no_retroactive_native_certificate']
    b=json.loads((OUT/'native-confirmation/build.json').read_text())
    assert sha(b['source'])==b['source_sha256']
    for header in b['source_headers']:assert sha(header['path'])==header['SHA256']
    text=Path(b['source']).read_text();assert text.count("p[6]='N'")==1
    source=R/'guest_native_after_math_v67.c';assert not source.exists()
    source.write_text(text.replace("p[6]='N'","p[6]='V'"))
    compiled=build(source,folder/'probe.exe',['-lkernel32','-ladvapi32','-luser32','-lgdi32'])
    nm=Path(compiled['arguments'][0]).with_name('i686-w64-mingw32-nm.exe')
    output=subprocess.run([str(nm),'--defined-only',compiled['executable']],capture_output=True,text=True,
                          check=True,creationflags=0x08000000).stdout
    symbols={s.split()[-1]:int(s.split()[0],16) for s in output.splitlines() if len(s.split())==3}
    b.update(compiled)
    for field,symbol in [('phase_VA','_v66_phase'),('ready_VA','_v67_ready'),('rows_VA','_v66_rows'),
                         ('baseline_VA','_v66_baseline'),('maintenance_VA','_v66_maintenance'),
                         ('diagnostic_VA','_v67_diagnostic'),('stress_rows_VA','_v67_stress_rows')]:b[field]=symbols[symbol]
    analysis=json.loads((OUT/'original-boot/run17/math-functional-analysis.json').read_text())
    receipts=dict(b['expected_persistent_file_receipts'])
    journal=analysis['journal']['raw_records'];import struct,hashlib
    receipts['/B67MFUNC.BIN']=hashlib.sha256(b''.join(struct.pack('<32I',*r) for r in journal)).hexdigest()
    b.update(parent_case='original-boot/run17',expected_persistent_file_receipts=receipts,
             expected_marker='/B67V003.BIN',prepared_only=True,
             parent_functional_evidence=str(parent),parent_functional_evidence_SHA256=sha(parent),
             original_system_code_only=True,arithmetic_cases_repeated=False,
             require_qualified_video_metadata=True,system_DLLs_modified=False,
             scope='Short native Autochk/desktop/shutdown and persistence confirmation on the archived run17 volume. Does not replace or retroactively certify the incomplete run17 host result.')
    for key in ['allow_native_autochk_dirty_input','expected_disk_SHA256','activation_state','preserved_parent_archive']:
        b.pop(key,None)
    (folder/'build.json').write_text(json.dumps(b,indent=2))
    print('NATIVE_AFTER_MATH_PREPARED_NO_ARITHMETIC_REPEAT',b['exe_sha256'])


if __name__=='__main__':main()
