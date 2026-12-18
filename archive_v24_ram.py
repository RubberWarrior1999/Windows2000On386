"""Losslessly archive preserved RAM captures and keep their readers usable."""
from pathlib import Path
import hashlib,json,zipfile
ROOT=Path(__file__).resolve().parent
labels=['v24-mendocino-stop7b-20261013T2305Z','v24-clean-stop7b-20261013T2319Z','v24-intel-stop7b-20261013T2325Z']
report=[]
for label in labels:
    folder=(ROOT/'reports'/label).resolve()
    assert folder.is_relative_to((ROOT/'reports').resolve())
    raw=folder/'guest-ram.bin';archive=folder/'guest-ram.zip'
    assert raw.is_file() and not archive.exists()
    before=hashlib.sha256(raw.read_bytes()).hexdigest()
    with zipfile.ZipFile(archive,'x',zipfile.ZIP_DEFLATED,compresslevel=1) as z:
        z.write(raw,'guest-ram.bin')
    with zipfile.ZipFile(archive) as z:
        assert z.namelist()==['guest-ram.bin']
        assert hashlib.sha256(z.read('guest-ram.bin')).hexdigest()==before
    reader=folder/'analyze_stop7b_ram.py'
    text=reader.read_text()
    old="ram = (HERE / 'guest-ram.bin').read_bytes()"
    assert old in text
    new="import zipfile\nram = (HERE / 'guest-ram.bin').read_bytes() if (HERE / 'guest-ram.bin').exists() else zipfile.ZipFile(HERE / 'guest-ram.zip').read('guest-ram.bin')"
    reader.write_text(text.replace(old,new))
    size=raw.stat().st_size
    raw.unlink()
    report.append({'capture':label,'sha256':before,'original_bytes':size,
                   'archive_bytes':archive.stat().st_size,'roundtrip_verified':True})
    print(json.dumps(report[-1]),flush=True)
(ROOT/'reports/v24-ram-archives.json').write_text(json.dumps(report,indent=2)+'\n')
