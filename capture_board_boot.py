"""Read-only firmware-stage variant of capture_startup; no guest/process writes."""
from pathlib import Path
import sys
source = Path(__file__).with_name('capture_startup.py')
code = source.read_text(encoding='utf-8')
old = "assert b'Windows 2000' in ram or b'GRUB4DOS' in ram"
assert code.count(old) == 1
code = code.replace(old, "assert b'Windows 2000' in ram or b'GRUB4DOS' in ram or all(int(s['cs_base'],16) in (0xf0000,0xffff0000) for s in samples), 'Neither firmware CPU context nor boot marker found'")
exec(compile(code, str(source), 'exec'))
