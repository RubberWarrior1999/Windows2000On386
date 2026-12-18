"""Prepare, do not run, the long reference test after the12-byte FAT correction."""
import json
import subprocess
from pathlib import Path
from build_checkpoint_probes_v58 import build
from v67_common import OUT, R, sha


def main():
    baseline_path = OUT/'original-boot/run05/build.json'
    prior = json.loads(baseline_path.read_text())
    assert prior['expected_phases'] == [1, 2, 1, 3]
    assert prior['stability_guest_ms_per_boot'] == 600000
    assert not prior.get('extra_files') and not prior.get('startup_payload')
    assert sha(prior['source']) == prior['source_sha256']
    assert all(sha(h['path']) == h['SHA256'] for h in prior['source_headers'])
    folder = OUT/'qualified-stability'
    folder.mkdir(exist_ok=False)
    thread_source = R/'reference_threads_v67_r4.h'
    text = thread_source.read_text()
    assert text.count('B67SIO.BIN') == 1
    header = R/'reference_qualified_v67.h'
    assert not header.exists()
    header.write_text(text.replace('B67SIO.BIN', 'B67JIO.BIN'))
    text = Path(prior['source']).read_text()
    assert text.count("p[6]='R'") == 1
    assert text.count('"reference_threads_v67_r4.h"') == 1
    text = text.replace("p[6]='R'", "p[6]='J'")
    text = text.replace('"reference_threads_v67_r4.h"', '"reference_qualified_v67.h"')
    source = R/'guest_qualified_reference_v67.c'
    assert not source.exists()
    source.write_text(text)
    compiled = build(source, folder/'probe.exe', ['-lkernel32','-ladvapi32','-luser32','-lgdi32'])
    nm = Path(compiled['arguments'][0]).with_name('i686-w64-mingw32-nm.exe')
    output = subprocess.run([str(nm),'--defined-only',compiled['executable']],
                            capture_output=True,text=True,check=True,creationflags=0x08000000).stdout
    symbols = {line.split()[-1]:int(line.split()[0],16)
               for line in output.splitlines() if len(line.split()) == 3}
    record = dict(prior)
    record.update(compiled)
    for key,symbol in [('phase_VA','_v66_phase'),('ready_VA','_v67_ready'),
                       ('rows_VA','_v66_rows'),('baseline_VA','_v66_baseline'),
                       ('maintenance_VA','_v66_maintenance'),('diagnostic_VA','_v67_diagnostic'),
                       ('stress_rows_VA','_v67_stress_rows')]:
        record[key] = symbols[symbol]
    record['source_headers'] = [dict(path=h['path'] if Path(h['path']) != thread_source else str(header),
                                   SHA256=sha(h['path'] if Path(h['path']) != thread_source else header))
                                for h in prior['source_headers']]
    for key in ['startup','expected_disk_SHA256']:
        record.pop(key, None)
    record.update(marker_letter='J', independent_persistence_file='B67JIO.BIN',
                  prepared_only=True, parent_build=str(baseline_path),parent_build_SHA256=sha(baseline_path),
                  reason_for_new_test='Earlier prolonged run05 preceded the12-byte allocation correction and lacked native shutdown certification. This test targets the qualified derived seed and closes those remaining obligations.',
                  substantive_workload_changed=False, unique_markers_avoid_historical_receipt_reuse=True)
    (folder/'build.json').write_text(json.dumps(record,indent=2))
    print('QUALIFIED_STABILITY_PREPARED_NOT_EXECUTED',record['exe_sha256'],flush=True)


if __name__ == '__main__':
    main()
