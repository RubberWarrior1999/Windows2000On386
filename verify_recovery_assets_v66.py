"""Read-only rehash of the two protected assets; no media regeneration."""
import json,time
from pathlib import Path
from perf_storage_v59 import sha
from storage_budget_v66 import OUT
from cleanup_media_perf_v62 import KEEP

def main():
    expected={KEEP:'71bd4ea06c53a3ea1a15dc2a3d25f5565853a21fe7e484c7ee5938adee266ba3',Path(r'C:\Users\user\Downloads\Windows 2000 - 386 installer v43 experimental.iso'):'b7b54cff46ba4a757c3f65923e67b9084da9a66931fd0697750c20883269493e'}
    rows=[]
    for path,digest in expected.items():
        stat=path.stat();actual=sha(path);after=path.stat()
        rows.append(dict(path=str(path),bytes=stat.st_size,SHA256=actual,expected_SHA256=digest,matches=actual==digest,stable_during_read=stat.st_size==after.st_size and stat.st_mtime_ns==after.st_mtime_ns))
    result=dict(unix=time.time(),assets=rows,all_expected_hashes_match=all(r['matches'] and r['stable_during_read'] for r in rows),read_only=True)
    (OUT/'boot-timer200/protected-final.json').write_text(json.dumps(result,indent=2))
    assert result['all_expected_hashes_match']
    print('PROTECTED_ASSETS_UNCHANGED',flush=True)

if __name__=='__main__':main()
