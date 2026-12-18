"""Read-only release preflight for failures discovered after the v17 driver tests.

This checks omissions and evidence bindings, not complete 386 compatibility.
It does not build an ISO, patch SFC, read live RAM, or open the VM disk.
Test ISOs may still be built while this release preflight is BLOCKED.
"""
from pathlib import Path
import argparse
import hashlib
import json

ROOT = Path(__file__).resolve().parent
TXFAUX = ROOT / 'reports/txfaux-atomics-audit-20261012T121143Z/validated-not-applied.json'
UPDATE = ROOT / 'reports/v17-update-error-20261012T1504Z/update-480bbbbd89d8.exe'
UPDATE_SHA = '480bbbbd89d8275bacdd5cfce22d845785de61a1fbee787ebd2f67c54eaf3e21'


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def omitted_sites(manifest, required):
    compiled = {(item['module']['sha256'], item['rva'], item['bytes'].lower())
                for item in manifest['items'] if item.get('module')}
    return [dict(module=name, sha256=digest, rva=hex(rva), bytes=code)
            for name, digest, rva, code in required
            if (digest, rva, code.lower()) not in compiled]


def inspect(iteration, root=ROOT):
    catalog = json.loads(TXFAUX.read_text(encoding='utf-8'))
    binary = Path(catalog['source_path'])
    if sha(binary) != catalog['sha256'] or sha(UPDATE) != UPDATE_SHA:
        raise ValueError('Preserved input hash changed; review evidence before proceeding')
    required = [('txfaux.dll', catalog['sha256'], site['rva'], site['bytes'])
                for site in catalog['items']]
    required.append(('update.exe', UPDATE_SHA, 0x7fa41, 'f00fb10a'))
    blockers, kernels = [], {}
    for name in ('ntoskrnl.exe', 'ntkrnlmp.exe'):
        binary = root / f'installer-v{iteration}' / name
        manifest = json.loads(binary.with_name(name + '.manifest.json').read_text())
        kernels[name] = sha(binary)
        if kernels[name] != manifest['output_sha256']:
            blockers.append(dict(kind='kernel_manifest_hash_mismatch', kernel=name))
        missing = omitted_sites(manifest, required)
        if missing:
            blockers.append(dict(kind='known_instruction_sites_missing', kernel=name,
                                 count=len(missing), sites=missing))
    # A past driver matrix PASS cannot establish safety of SFC restoration.
    # Require a separately reviewed validation report for these exact kernels.
    proof_path = root / f'reports/iteration{iteration}-installation-release-validation.json'
    if not proof_path.exists():
        blockers.append(dict(kind='installation_and_signature_validation_missing',
                             expected_report=str(proof_path)))
    else:
        proof = json.loads(proof_path.read_text(encoding='utf-8'))
        problems = []
        if proof.get('iteration') != iteration or proof.get('kernel_sha256') != kernels:
            problems.append('Proof is not bound to this iteration and these kernel bytes')
        if proof.get('reviewed') is not True:
            problems.append('Validation has not been reviewed')
        checks = ('own_trust_positive_and_negative_cases', 'all_restore_sources_accounted',
                  'txfaux_and_update_runtime_regressions', 'full_exact_binary_regression')
        for check in checks:
            entry = proof.get('checks', {}).get(check, {})
            evidence = root / entry.get('evidence', '__missing__')
            if (entry.get('passed') is not True or not evidence.is_file()
                    or sha(evidence) != entry.get('evidence_sha256')):
                problems.append('Missing, failed, or changed evidence: ' + check)
        runs = proof.get('clean_installations', [])
        ids = [run.get('run_id') for run in runs]
        if len(runs) < 2 or not all(ids) or len(set(ids)) != len(ids):
            problems.append('At least two independent clean installation runs required')
        iso = root / proof.get('iso_path', '__missing__')
        if not iso.is_file() or sha(iso) != proof.get('iso_sha256'):
            problems.append('ISO hash missing or changed')
        for run in runs:
            evidence = root / run.get('evidence', '__missing__')
            if (run.get('passed') is not True or run.get('iso_sha256') != proof.get('iso_sha256')
                    or not evidence.is_file() or sha(evidence) != run.get('evidence_sha256')):
                problems.append('Unbound or failed installation run: ' + str(run.get('run_id')))
            for stage in ('after_setup', 'after_reboot', 'after_sfc'):
                if run.get(stage, {}).get('installed_kernel_sha256') != kernels['ntoskrnl.exe']:
                    problems.append('Kernel preservation unverified: ' + stage)
                if (stage != 'after_setup' and run.get(stage, {}).get('resident_kernel_sha256')
                        != kernels['ntoskrnl.exe']):
                    problems.append('Resident UP kernel unverified: ' + stage)
        if problems:
            blockers.append(dict(kind='installation_validation_incomplete', problems=problems))
    return dict(iteration=iteration, status='BLOCKED' if blockers else 'PASS',
                scope='Known post-v17 omissions and reviewed installation evidence only',
                read_only=True, complete_compatibility_claim=False,
                kernel_sha256=kernels, required_sites=len(required), blockers=blockers)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('iteration', type=int)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    result = inspect(args.iteration)
    encoded = json.dumps(result, indent=2)
    if args.output:
        with args.output.open('x', encoding='utf-8') as stream:
            stream.write(encoded + '\n')
    print(encoded)
    raise SystemExit(0 if result['status'] == 'PASS' else 1)
