"""Generate a normal or optional VGA BOOT.INI copy; never open a VM disk."""
import argparse
import hashlib
import json
from pathlib import Path
import re


def select_mode(raw, mode):
    if mode not in ('normal', 'ligero'):
        raise ValueError('Unknown video mode')
    lines = raw.decode('cp1252').splitlines(keepends=True)
    section = ''
    count = 0
    for index, line in enumerate(lines):
        body = line.rstrip('\r\n')
        ending = line[len(body):]
        if body.strip().startswith('['):
            section = body.strip().lower()
        if section != '[operating systems]' or not body.lower().startswith('multi('):
            continue
        if body.count('"') != 2:
            raise ValueError('Unexpected Windows boot entry')
        prefix, description, options = body.split('"')
        if not re.search(r'(?i)\\WINNT(?:\.\d+)?=', prefix):
            raise ValueError('Expected a Windows 2000 WINNT boot entry')
        if re.search(r'(?i)/(NOGUIBOOT|SAFEBOOT)(?:\b|:)', options):
            raise ValueError('Review existing diagnostic flags before selecting a mode')
        options = re.sub(r'(?i)\s+/BASEVIDEO\b', '', options)
        if mode == 'ligero':
            options = options.rstrip() + ' /BASEVIDEO'
        lines[index] = prefix + '"' + description + '"' + options + ending
        count += 1
    if count != 1:
        raise ValueError('Expected exactly one Windows 2000 entry; review multiboot manually')
    return ''.join(lines).encode('cp1252')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--boot-ini', required=True, type=Path)
    parser.add_argument('--mode', required=True, choices=['normal', 'ligero'])
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    if args.boot_ini.resolve() == args.output.resolve():
        parser.error('Output must be a separate file; keep the original')
    raw = args.boot_ini.read_bytes()
    result = select_mode(raw, args.mode)
    with args.output.open('xb') as target:
        target.write(result)
    print(json.dumps(dict(mode=args.mode, input_sha256=hashlib.sha256(raw).hexdigest(),
                          output_sha256=hashlib.sha256(result).hexdigest(),
                          original_preserved=True, disk_modified=False), indent=2))


if __name__ == '__main__':
    main()
