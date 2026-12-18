import json,sys
from perf_storage_v59 import R
from build_checkpoint_probes_v58 import build
out=R/'reports/performance-v62'/('kernel32-pilot-r6' if '--r6' in sys.argv else 'kernel32-pilot-r5' if '--r5' in sys.argv else 'kernel32-pilot-r4' if '--r4' in sys.argv else 'kernel32-pilot-r3' if '--r3' in sys.argv else 'kernel32-pilot');out.mkdir(exist_ok=False)
manifest=build(R/'kernel32_pilot_perf_v62.c',out/'kernel32-pilot.exe',['-lkernel32'])
manifest.update(scope='Same-size eight-byte rewrite in the test process KERNEL32 image COW page. A/B/A resource API operations, actual entry breakpoint witness, child isolation and restore. No system DLL file replacement or global certificate.',expected_phases=3,expected_cases_per_phase=8,performance_measurement=False,production_promoted=False)
(out/'build.json').write_text(json.dumps(manifest,indent=2));print('BUILT')
