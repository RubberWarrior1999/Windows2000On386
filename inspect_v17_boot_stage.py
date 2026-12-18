"""Inspect a saved v17 capture using its exact kernel manifest."""
from pathlib import Path
R=Path(__file__).resolve().parent
source=(R/'inspect_v16_boot_stage.py').read_text().replace('installer-v16','installer-v17')
exec(compile(source,str(R/'inspect_v16_boot_stage.py'),'exec'))
