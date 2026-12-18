"""Fresh read-only preservation checks. Never rewrites v57 verification."""
import csv,hashlib,json,re,zipfile
from pathlib import Path
from recover_windows_v57x import R,O
from investigate_boot_v58 import OUT
def sha(p):
    with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(p):return json.loads(Path(p).read_text(encoding='utf-8'))
def main():
    previous=R/'reports/performance-v57';old=read(previous/'verification.json');records=[]
    def check(path,expected):
        actual=sha(path);assert actual==expected,(str(path),actual,expected);records.append(dict(path=str(path),sha256=actual,unchanged=True))
    check(previous/'source-snapshot.zip',old['source_snapshot_sha256'])
    check(previous/'extension/recovery-source-snapshot.zip','5831465533d8e47a3fa8da4442fc04fce02731f1d09578ca739530877822558c')
    maintenance=R/'documentation/maintenance-20261203';refresh={r['path']:r['current_sha256'] for r in read(maintenance/'evidence-index-refresh.json')['updated_after_historical_summary_export']};strict=0
    with (maintenance/'evidence-index.csv').open(encoding='utf-8-sig',newline='') as f:
        for row in csv.DictReader(f):
            if re.match(r'^(reports/(movzx-v47|maxperf-v54|superopt-v55)/|installer-v(47|54)/)',row['path']):check(R/row['path'],refresh.get(row['path'],row['sha256']));strict+=1
    for row in read(previous/'baseline.json')['strict_and_previous_records']:check(row['path'],row['sha256'])
    for row in old['preserved_media']:check(row['path'],row['sha256']);print('PRESERVED',Path(row['path']).name,flush=True)
    checkpoint=read(O/'native-functional-baseline/checkpoint.json');check(checkpoint['disk'],checkpoint['disk_sha256'])
    for row in checkpoint['files']:check(row['path'],row['sha256'])
    result=dict(status='PASS_FRESH_HASHES',strict_historical_artifacts=strict,protected_checkpoint_SHA256=checkpoint['disk_sha256'],checkpoint_config_files=len(checkpoint['files']),records=records,ISO_changed=False,strict_changed=False,previous_v57_archives_unchanged=True)
    (OUT/'preservation.json').write_text(json.dumps(result,indent=2));print('PRESERVATION PASS',strict,'strict artifacts',flush=True)
if __name__=='__main__':main()
