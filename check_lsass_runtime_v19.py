"""Verify the resident v19 shim, 200 ms timer and live process counters."""
from pathlib import Path
R=Path(__file__).resolve().parent
source=(R/'check_lsass_runtime_v18.py').read_text()
source=source.replace('installer-v18','installer-v19').replace('v18','v19')
exec(compile(source,str(R/'check_lsass_runtime_v18.py'),'exec'))
