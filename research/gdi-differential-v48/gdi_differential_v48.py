"""Read-only differential evidence engine. No guest writes or promotion side effects.

The adapter supplies explicit functional/incidental fields. Unknown raw fields must
remain functional; manifests and normalized records are outputs, never evidence
that a probe actually ran. XP-specific decoders below retain every DWORD.
"""
from __future__ import annotations
import argparse
import csv
import hashlib
import json
import struct
from pathlib import Path


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def words128(data):
    if len(data) != 128:
        raise ValueError(f"record size {len(data)}, expected 128")
    return list(struct.unpack('<32I', data))


def normalize_native(data):
    w = words128(data)
    expected = {0: 0x4e323456, 1: 42, 2: 0, 3: 4096, 4: 4096,
                8: 4, 9: 4, 10: 0x12345678, 11: 0xdeadbeef,
                12: 1, 13: 1, 14: 1, 18: 0, 19: 4, 20: 0,
                21: 0x21444e45}
    failures = [f'dword[{i}]={w[i]:08x}, expected {v:08x}'
                for i, v in expected.items() if w[i] != v]
    if (w[6] - w[5]) & 0xffffffff != w[7]:
        failures.append('elapsed time inconsistent with modular timestamps')
    if w[15] & 3 != 3 or w[16] & 3 != 3:
        failures.append('CS/SS RPL is not Ring 3')
    return {'raw_sha256': sha256(data), 'valid': not failures,
            'failures': failures,
            'functional': {str(i): v for i, v in enumerate(w) if i not in (5, 6, 7)},
            'incidental': {'start_ms': w[5], 'end_ms': w[6], 'elapsed_ms': w[7]},
            'exception_observations': {'read_only': w[12], 'int3': w[13],
                'trap_flag': w[14], 'cs': w[15], 'ss': w[16], 'dr6': w[17],
                'hardware_breakpoints': w[19]},
            'coverage_limit': 'Recorded functional outcomes; not a full exception event trace.'}


def normalize_emf(data, expected_window):
    w = words128(data)
    if len(expected_window) != 16:
        raise ValueError('expected instruction window must be 16 bytes')
    expected = {0: 0x45373456, 1: 47, 2: 0, 3: 14, 4: 16, 5: 16,
                11: 196608, 12: 196608, 13: 1, 14: 0, 15: 0x21444e45}
    failures = [f'dword[{i}]={w[i]:08x}, expected {v:08x}'
                for i, v in expected.items() if w[i] != v]
    before, after = data[64:80], data[80:96]
    if before != expected_window or after != expected_window:
        failures.append('live instruction bytes do not match the bound image')
    # LastError and all reserved words stay functional. Handles are not recorded.
    excluded = {6, 7, 8, 10, *range(16, 24)}
    return {'raw_sha256': sha256(data), 'valid': not failures,
            'failures': failures,
            'functional': {str(i): v for i, v in enumerate(w) if i not in excluded},
            'incidental': {'pid': w[6], 'start_ms': w[7], 'end_ms': w[8],
                           'elapsed_ms': (w[8] - w[7]) & 0xffffffff,
                           'gdi_load_base': w[10]},
            'implementation': {'before': before.hex(), 'after': after.hex(),
                               'expected': expected_window.hex()},
            'api_coverage': 'Checked-success outcomes only; individual raw API return values are not logged.'}


def bitmap_compare(a, b, width=256, height=256, stride=768,
                   channels='BGR', top_down=True, differences_path=None):
    if width <= 0 or height <= 0 or stride < width * len(channels):
        raise ValueError('invalid bitmap geometry')
    expected = stride * height
    if len(a) != expected or len(b) != expected:
        raise ValueError(f'bitmap sizes {len(a)}/{len(b)}, expected {expected}')
    rows = []
    pixels = set()
    padding = 0
    for offset, (left, right) in enumerate(zip(a, b)):
        if left == right:
            continue
        row, within = divmod(offset, stride)
        y = row if top_down else height - 1 - row
        if within >= width * len(channels):
            x, channel = None, 'padding'
            padding += 1
        else:
            x, ch = divmod(within, len(channels))
            channel = channels[ch]
            pixels.add((x, y))
        rows.append({'offset': offset, 'x': x, 'y': y, 'channel': channel,
                     'reference': left, 'experimental': right})
    if differences_path is not None:
        with Path(differences_path).open('w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=['offset', 'x', 'y', 'channel', 'reference', 'experimental'])
            writer.writeheader()
            writer.writerows(rows)
    bbox = None
    if pixels:
        bbox = [min(x for x, y in pixels), min(y for x, y in pixels),
                max(x for x, y in pixels), max(y for x, y in pixels)]
    return {'equal': not rows, 'bytes_compared': expected,
            'reference_sha256': sha256(a), 'experimental_sha256': sha256(b),
            'different_bytes': len(rows), 'different_pixels': len(pixels),
            'different_padding_bytes': padding, 'bounding_box': bbox,
            'first_difference': rows[0] if rows else None,
            'reference_nonzero_bytes': sum(v != 0 for v in a),
            'experimental_nonzero_bytes': sum(v != 0 for v in b),
            'operation_attribution': 'not applicable' if not rows else 'requires ordered operation snapshots; not inferred from final pixels'}


def first_divergent_operation(reference, experimental):
    """Snapshots must be ordered after identical operation IDs and inputs."""
    if len(reference) != len(experimental):
        return {'status': 'incomparable_trace_lengths'}
    for a, b in zip(reference, experimental):
        if a['operation'] != b['operation'] or a['input_sha256'] != b['input_sha256']:
            return {'status': 'incomparable_operation_or_inputs'}
        if a['bitmap'] != b['bitmap'] or a['functional'] != b['functional']:
            return {'status': 'first_divergence', 'operation': a['operation']}
    return {'status': 'equal'}


def pe_window(image, rva, size, actual_base=None):
    """Read exact PE32 bytes. Reject relocation-sensitive windows at other bases."""
    if image[:2] != b'MZ':
        raise ValueError('not MZ')
    pe = struct.unpack_from('<I', image, 0x3c)[0]
    if image[pe:pe + 4] != b'PE\0\0':
        raise ValueError('not PE')
    n, optional_size = struct.unpack_from('<H', image, pe + 6)[0], struct.unpack_from('<H', image, pe + 20)[0]
    opt = pe + 24
    if struct.unpack_from('<H', image, opt)[0] != 0x10b:
        raise ValueError('only PE32 supported')
    base = struct.unpack_from('<I', image, opt + 28)[0]
    sections = opt + optional_size
    def read_rva(address, length):
        for i in range(n):
            vs, va, raw_size, ptr = struct.unpack_from('<IIII', image, sections + i * 40 + 8)
            if va <= address and address + length <= va + raw_size:
                result = image[ptr + address - va:ptr + address - va + length]
                if len(result) != length:
                    break
                return result
        raise ValueError('RVA not fully backed by raw section bytes')
    if actual_base is not None and actual_base != base:
        count = struct.unpack_from('<I', image, opt + 92)[0]
        if count > 5:
            rr, rs = struct.unpack_from('<II', image, opt + 96 + 5 * 8)
            if rs:
                reloc = read_rva(rr, rs)
                pos = 0
                while pos < rs:
                    page, length = struct.unpack_from('<II', reloc, pos)
                    if length < 8 or length % 2 or pos + length > rs:
                        raise ValueError('invalid relocation block')
                    for j in range(pos + 8, pos + length, 2):
                        entry = struct.unpack_from('<H', reloc, j)[0]
                        kind, target = entry >> 12, page + (entry & 4095)
                        if kind and target < rva + size and target + 8 > rva:
                            raise ValueError('relocated window requires an explicit relocation adapter')
                    pos += length
    return read_rva(rva, size)


def compare_records(reference, experimental):
    return {'valid': reference['valid'] and experimental['valid'],
            'functional_equal': reference['functional'] == experimental['functional'],
            'different_fields': {k: [reference['functional'].get(k), experimental['functional'].get(k)]
                for k in sorted(reference['functional'].keys() | experimental['functional'].keys())
                if reference['functional'].get(k) != experimental['functional'].get(k)}}


TRACE_APIS = ['GetModuleHandleA', 'CreateCompatibleDC', 'CreateDIBSection',
    'SelectObject', 'CreateEnhMetaFileW', 'TextOutW', 'CloseEnhMetaFile',
    'PlayEnhMetaFile', 'GdiFlush', 'CreateFileA', 'WriteFile', 'CloseHandle',
    'DeleteEnhMetaFile', 'DeleteObject', 'DeleteDC']
EXPECTED_API_IDS = [1, 2, 3, 4, 5] + [6]*16 + [7] + [8]*16 + [9,10,11,12,13,4,14,15,10,11,12]


def normalize_api(data, gdi_base):
    if len(data) < 16 or (len(data)-16) % 8:
        raise ValueError('malformed API trace')
    magic, version, length, reserved = struct.unpack_from('<4I',data)
    if (magic,version,length,reserved) != (0x41383456,48,len(data),0):
        raise ValueError('invalid API trace header')
    entries = list(struct.iter_unpack('<II',data[16:]))
    failures = []
    if [api for api,value in entries] != EXPECTED_API_IDS:
        failures.append('API sequence is not the complete expected workload')
    functional, raw, incidental = {}, [], {}
    occurrences = {}
    handle_ids = {1,2,3,4,5,7,10}
    dib = None
    for n,(api,value) in enumerate(entries):
        if not 1 <= api <= len(TRACE_APIS):
            failures.append(f'unknown API id {api}')
            continue
        name = TRACE_APIS[api-1]
        occurrences[api] = occurrences.get(api,0)+1
        label = f'{n:02d}:{name}#{occurrences[api]}'
        raw.append({'index':n,'api':name,'occurrence':occurrences[api],'raw_eax':value})
        if api in handle_ids:
            valid = value != 0xffffffff if api == 10 else value not in (0,0xffffffff)
            functional[label] = {'kind':'opaque_handle', 'valid':valid}
            incidental[label] = value
        else:
            valid = value != 0
            # Preserve the complete BOOL return, not merely nonzero status.
            functional[label] = {'kind':'BOOL','raw_eax':value,'success':valid}
        if not valid:
            failures.append(f'{label} indicates failure')
        if api == 1:
            functional[label]['matches_recorded_gdi_base'] = value == gdi_base
            if value != gdi_base:
                failures.append('GetModuleHandle return does not match EMF record')
        if api == 3:
            dib = value
        if api == 4 and occurrences[api] == 2:
            functional[label]['returns_original_dib'] = value == dib
            if value != dib:
                failures.append('SelectObject restore did not return the created DIB')
    return {'valid':not failures, 'failures':failures,'functional':functional,
            'incidental':incidental,'raw_returns':raw,'raw_sha256':sha256(data),
            'coverage_limit':'The trace writer own I/O is checked by process exit, not recursively traced.'}


def compare_xp_files(reference, experimental, output):
    """Artifact comparison only. Boot/freshness/coverage gates remain separate."""
    reference, experimental, output = Path(reference), Path(experimental), Path(output)
    if output.resolve() in (reference.resolve(), experimental.resolve()):
        raise ValueError('output must not overwrite evidence')
    output.mkdir(parents=True, exist_ok=True)
    normalized = []
    manifests = []
    for case in (reference, experimental):
        manifest = {}
        def read(name):
            data = (case / name).read_bytes()
            manifest[name] = {'size': len(data), 'sha256': sha256(data)}
            return data
        emf = read('V47EMF.BIN')
        gdi = read('GDI32-installed-after-run.DLL')
        expected = pe_window(gdi, 0x11679, 16, words128(emf)[10])
        normalized.append({'emf': normalize_emf(emf, expected),
            'api': normalize_api(read('V48API.BIN'),words128(emf)[10]),
            'native': [normalize_native(read(f'V42GX{i}.BIN')) for i in range(8)]})
        read('V47PIX.BIN')
        manifests.append(manifest)
    bitmap = bitmap_compare((reference / 'V47PIX.BIN').read_bytes(),
                            (experimental / 'V47PIX.BIN').read_bytes(),
                            differences_path=output / 'pixel-differences.csv')
    emf_comparison = compare_records(normalized[0]['emf'], normalized[1]['emf'])
    api_comparison = compare_records(normalized[0]['api'], normalized[1]['api'])
    native_comparison = [compare_records(a, b) for a, b in zip(normalized[0]['native'], normalized[1]['native'])]
    comparisons = [emf_comparison, api_comparison, *native_comparison]
    passed = bitmap['equal'] and all(c['valid'] and c['functional_equal'] for c in comparisons)
    report = {'schema': 'gdi-differential-v48', 'artifact_comparison_pass': passed,
        'bitmap': bitmap, 'emf': emf_comparison, 'api':api_comparison,'native': native_comparison,
        'raw_manifests': manifests, 'promotion_authorized': False,
        'remaining_gates': ['independently verified freshness and clean shutdown',
            'bound probe/image/configuration hashes', 'RVA execution evidence',
            'two independent A/B pairs', 'profile-specific release evaluation'],
        'performance': {'evaluated': False, 'reason': 'Functional comparison is independent of timing.'}}
    for name, data in [('comparison.json', report), ('normalized-reference.json', normalized[0]),
                       ('normalized-experimental.json', normalized[1])]:
        (output / name).write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8')
    return report


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('reference')
    p.add_argument('experimental')
    p.add_argument('--output', required=True)
    args = p.parse_args()
    result = compare_xp_files(args.reference, args.experimental, args.output)
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result['artifact_comparison_pass'] else 1)
