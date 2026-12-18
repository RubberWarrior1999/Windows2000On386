import json,sys
from perf_storage_v59 import R
from build_checkpoint_probes_v58 import build
out=R/'reports/performance-v62'/('component-pilot-r5' if '--r5' in sys.argv else 'component-pilot-r4' if '--r4' in sys.argv else 'component-pilot-r3' if '--r3' in sys.argv else 'component-pilot-r2' if '--r2' in sys.argv else 'component-pilot');out.mkdir(exist_ok=True);assert not (out/'build.json').exists()
manifest=build(R/'component_pilot_perf_v62.c',out/'component-pilot.exe',['-lkernel32'])
manifest.update(scope='Process-private copied function, original and compacted clones. Native NTDLL remains unchanged. Full ABI outputs, partial registers and read-fault restart sampled; no global entry or performance certification.',expected_cases=192,expected_faults=256,installed_system_DLL_replaced=False,production_promoted=False)
(out/'build.json').write_text(json.dumps(manifest,indent=2));print('BUILT',flush=True)
