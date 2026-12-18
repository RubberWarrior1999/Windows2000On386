"""Check real rebuilt SP4 payloads and reject a regression to the stock kernels."""
from pathlib import Path
import json
import sys
from rebuild_sp4_cab import digest, members, verify_members


def verify(work):
    report = json.loads((work / 'report.json').read_text())
    original, verified = work / 'original', work / 'verified'
    table = members((work / 'rebuilt/SP4.CAB').read_bytes())
    expected = {}
    for entry in table:
        name = entry['name'].casefold()
        if name in report['kernel_sha256']:
            expected[name] = dict(size=(verified / entry['name']).stat().st_size,
                                  sha256=report['kernel_sha256'][name])
        else:
            expected[name] = dict(size=(original / entry['name']).stat().st_size,
                                  sha256=digest(original / entry['name']))
    verify_members(verified, expected)
    try:
        verify_members(original, expected)
    except ValueError:
        pass
    else:
        raise AssertionError('Stock kernels were accepted as patched recovery members')
    # Also reject a changed non-kernel member, without modifying real evidence.
    altered = {n: dict(v) for n, v in expected.items()}
    other = next(n for n in altered if n not in report['kernel_sha256'])
    altered[other]['sha256'] = '0' * 64
    try:
        verify_members(verified, altered)
    except ValueError:
        pass
    else:
        raise AssertionError('Changed non-kernel member was accepted')
    return dict(status='PASS', members_checked=len(expected),
                stock_kernel_regression_rejected=True, changed_other_member_rejected=True,
                source_files_modified=False, signature_acceptance_tested=False)


if __name__ == '__main__':
    work = Path(sys.argv[1])
    result = verify(work)
    with (work / 'regression-check.json').open('x') as stream:
        stream.write(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))
