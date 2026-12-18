"""Read-only verification of retained media; writes a local audit receipt."""
import hashlib
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
KEEP = ROOT / 'reports/performance-v58/protected-am386-explorer/disk.img'
ISO = ROOT.parent / 'Windows 2000 - 386 installer v43 experimental.iso'
EXPECTED = {
    KEEP: '832ec9db058ea049ccbea594c7442a6104cdfeceb21ff6b6bfec23d05f581d88',
    ISO: 'b7b54cff46ba4a757c3f65923e67b9084da9a66931fd0697750c20883269493e',
}


def main():
    hashes = []
    for path, expected in EXPECTED.items():
        with path.open('rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        assert digest == expected, str(path)
        hashes.append(dict(path=str(path), bytes=path.stat().st_size, sha256=digest))
    args = ['rg', '--files', '--hidden', '--no-ignore']
    for suffix in ['iso', 'img', 'vhd', 'vhdx', 'vdi', 'qcow2', 'hdd', 'raw', 'vmdk', 'qcow', 'vfd']:
        args += ['-g', '*.' + suffix]
    scan = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, creationflags=0x08000000)
    assert scan.returncode in (0, 1), scan.stderr
    images = sorted(str((ROOT / name).resolve()) for name in scan.stdout.splitlines())
    isos = sorted(str(p.resolve()) for p in ROOT.parent.glob('*2000*.iso'))
    stage = ROOT / 'reports/performance-v59/cleanup'
    rows = [json.loads(line) for line in (stage / 'removals.jsonl').read_text().splitlines() if line.strip()]
    removed = {row['path']: row for row in rows if row['phase'] == 'REMOVED'}
    verified_only_absent = {row['path']: row for row in rows if row['phase'] == 'VERIFIED_BEFORE_REMOVAL' and row['path'] not in removed and not Path(row['path']).exists()}
    passes = [dict(report=str(p), **json.loads(p.read_text())) for p in sorted(stage.glob('pass-*.json'))]
    report = dict(
        checked_at_utc=datetime.now(timezone.utc).isoformat(),
        retained_hashes=hashes,
        remaining_project_media=images,
        remaining_windows2000_isos=isos,
        exactly_one_disk_and_iso=(images == [str(KEEP.resolve())] and isos == [str(ISO.resolve())]),
        completed_passes=passes,
        historical_and_current_journal_removed_count=len(removed),
        historical_and_current_journal_logical_bytes=sum(row['bytes'] for row in removed.values()),
        absent_with_only_pre_removal_receipt=list(verified_only_absent.values()),
        physical_space_not_inferred_from_logical_size=True,
        archived_inputs_verification=json.loads((HERE / 'archive-verification.json').read_text()),
        unchanged_scope='Windows 2000 only; source binaries, reports, configurations and recovery packages retained',
    )
    (HERE / 'verificacion.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    print(json.dumps({key: report[key] for key in ['exactly_one_disk_and_iso', 'remaining_project_media', 'remaining_windows2000_isos', 'historical_and_current_journal_removed_count']}, indent=2))


if __name__ == '__main__':
    main()
