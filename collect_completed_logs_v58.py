"""Additive log collection after the owned VM has produced a stopped result."""
import hashlib,json,sys
from recover_windows_v57x import FAT16
from investigate_boot_v58 import OUT
def main(label):
    assert all(c.isalnum() or c=='-' for c in label);case=OUT/'windows'/label;r=json.loads((case/'result.json').read_text());assert r.get('stopped_snapshot')
    fs=FAT16(case/'vm/disk.img')
    try:logs={p:fs.content(p).decode(errors='replace') for p in ['/B58GDI.TXT','/B58MR2.TXT','/B58LOD.TXT','/B58APP.TXT','/B58CHD.TXT','/B58DRV.TXT','/B58CMD.TXT','/B58STD.TXT'] if p in fs.files}
    finally:fs.close()
    p=case/'collected-probe-logs.json';assert not p.exists();p.write_text(json.dumps(dict(result_SHA256=hashlib.sha256((case/'result.json').read_bytes()).hexdigest(),frozen_result=True,logs=logs),indent=2));print(json.dumps(logs,indent=2),flush=True)
if __name__=='__main__':main(sys.argv[1])
