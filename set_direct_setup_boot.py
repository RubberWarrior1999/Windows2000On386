"""Try direct SETUPLDR chainloading; back up auxiliary boot image first."""
from pathlib import Path
import sys,shutil,json,hashlib
from prepare_iteration1_vm import replace_fat_file
R=Path(__file__).resolve().parent;N=int(sys.argv[1]);vm=R/f'vm/windows2000-386-v{N}';boot=vm/'boot-cd-386.img';backup=vm/'boot-cd-386.before-direct.img'
assert not backup.exists();shutil.copy2(boot,backup)
menu=f'timeout 1\r\ndefault 0\r\ntitle Windows 2000 v{N} - direct SETUPLDR - 386\r\ncdrom --init\r\nmap --hook\r\nroot (cd0)\r\nchainloader (cd0)/I386/SETUPLDR.BIN\r\nboot\r\n'.encode('ascii')
replace_fat_file(boot,'/MENU.LST',menu)
report=dict(backup=str(backup),auxiliary_boot_sha256=hashlib.sha256(boot.read_bytes()).hexdigest(),menu=menu.decode(),iso_unchanged=True,boot_not_yet_verified=True)
(R/f'reports/iteration{N}-direct-boot.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
