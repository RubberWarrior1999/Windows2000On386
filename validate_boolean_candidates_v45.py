"""Validate the seven frozen v43 proposals; never modify an ISO or guest.

Independent SMT semantics, execution differentials, exact v43 media checks,
and original-PC entry/layout checks. NOP layouts are test fixtures only.
"""
import collections
import bisect
import gzip
import hashlib
import io
import json
import random
import subprocess
from pathlib import Path

import direct_386_backend as d
import boolean_algebra_v43 as dependencies  # Z3 dependency only, not its model.
from validate_arithmetic_candidates_v42 import parent_entries
from audit_strength_v42 import forbidden_windows
import build_direct_iso_v31 as media
from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_MEM_INVALID, UcError
from unicorn import x86_const as ux

z = dependencies.z
R = d.R
OUT = R / 'reports/boolean-validation-v45'
REGS = ('eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp')
BITS = dict(CF=0, PF=2, AF=4, ZF=6, SF=7, OF=11)
UCREGS = {r: getattr(ux, 'UC_X86_REG_' + r.upper()) for r in REGS}


def static_index(p, digest):
    """Rooted v42 code rules, with merged data intervals and mapped-byte reads.

    Avoid an O(instructions * import-name-intervals) scan of the full kernel.
    Relocated pointers remain vetoes, never independent code authority.
    """
    ranges = []
    for index in (0, 1, 2, 3, 5, 6, 9, 10, 11, 12, 13):
        dd = p.OPTIONAL_HEADER.DATA_DIRECTORY[index]
        if dd.VirtualAddress and dd.Size:
            ranges.append((dd.VirtualAddress, dd.VirtualAddress + dd.Size))
    for desc in getattr(p, 'DIRECTORY_ENTRY_IMPORT', []):
        size = (len(desc.imports)+1)*4
        ranges.extend([(desc.struct.FirstThunk, desc.struct.FirstThunk+size),
                       (desc.struct.OriginalFirstThunk, desc.struct.OriginalFirstThunk+size),
                       (desc.struct.Name, desc.struct.Name+len(desc.dll)+1)])
        for item in desc.imports:
            at = item.hint_name_table_rva
            if item.name and at is not None:
                ranges.append((at, at+len(item.name)+3))
    exports = [e for e in getattr(getattr(p, 'DIRECTORY_ENTRY_EXPORT', None), 'symbols', []) if not e.forwarder]
    for e in exports:
        if e.name and e.name_offset:
            at = p.get_rva_from_offset(e.name_offset)
            ranges.append((at, at+len(e.name)+1))
    merged = []
    for lo, hi in sorted(ranges):
        if merged and lo <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(hi, merged[-1][1]))
        else:
            merged.append((lo, hi))
    starts = [lo for lo, hi in merged]
    def is_data(lo, hi):
        index = bisect.bisect_left(starts, hi)
        return index > 0 and merged[index-1][1] > lo
    image = p.get_memory_mapped_image()
    cut = min((s.VirtualAddress for s in p.sections if s.Name.startswith(b'.386')), default=p.OPTIONAL_HEADER.SizeOfImage)
    executable = [(s.VirtualAddress, s.VirtualAddress+max(s.Misc_VirtualSize, s.SizeOfRawData))
                  for s in p.sections if s.Characteristics & 0x20000000 and s.Characteristics & 0x20]
    roots = {p.OPTIONAL_HEADER.AddressOfEntryPoint} | {e.address for e in exports} | parent_entries().get(digest, set())
    md = d.Cs(d.CS_ARCH_X86, d.CS_MODE_32)
    todo = list(roots)
    rooted, owners, ambiguous, unknown = {}, {}, set(), []
    while todo:
        at = todo.pop()
        if at in rooted or not 0 <= at < cut or is_data(at, at+1):
            continue
        if not any(lo <= at < hi for lo, hi in executable):
            continue
        ins = next(md.disasm_lite(image[at:at+15], at), None)
        if ins is None:
            continue
        _, size, op, args = ins
        if is_data(at, at+size):
            continue
        rooted[at] = (size, op, args)
        for byte in range(at, at+size):
            if byte in owners and owners[byte] != at:
                ambiguous.update((at, owners[byte]))
            owners[byte] = at
        target = int(args, 16) if args.startswith('0x') and ',' not in args and ' ' not in args else None
        if op in ('ret','retf','iret','iretd','int3','ud2','hlt','int','into','sysenter','sysexit'):
            continue
        if op == 'jmp':
            if target is None:
                unknown.append(at)
            else:
                todo.append(target)
        else:
            todo.append(at+size)
            if op.startswith(('j','loop','call')) and target is not None:
                todo.append(target)
    targets = set(roots)
    linear = d.Cs(d.CS_ARCH_X86, d.CS_MODE_32)
    linear.skipdata = True
    for sec in p.sections:
        if sec.Characteristics & 0x20000000:
            for at, size, op, args in linear.disasm_lite(sec.get_data(), sec.VirtualAddress):
                if op.startswith(('j','loop','call')) and args.startswith('0x') and ',' not in args and ' ' not in args:
                    targets.add(int(args, 16))
    relocs = []
    for block in getattr(p, 'DIRECTORY_ENTRY_BASERELOC', []):
        for entry in block.entries:
            if entry.type:
                assert entry.type == 3
                relocs.append(entry.rva)
                value = int.from_bytes(p.get_data(entry.rva,4), 'little') - p.OPTIONAL_HEADER.ImageBase
                if 0 <= value < p.OPTIONAL_HEADER.SizeOfImage:
                    targets.add(value)
    return rooted, ambiguous, merged, unknown, targets, relocs


def dump(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n', encoding='utf-8')


def sha_file(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def candidates():
    audit = json.loads((R / 'reports/boolean-v43/audit.json').read_text())
    result = []
    for module in audit['modules']:
        with gzip.open(module['report'], 'rt', encoding='utf-8') as stream:
            row = json.load(stream)
        for candidate in row['candidates']:
            if not candidate['reasons']:
                result.append(dict(id=len(result) + 1, module=row['module'],
                                   sha256=row['sha256'], source=row['source'], **candidate))
    assert len(result) == 7, 'Frozen seven-candidate objective changed'
    return result


def independent_model(raw, prefix):
    """Only the instruction set actually used by the seven and their guards."""
    regs = {r: z.BitVec('input_' + r, 32) for r in REGS}
    flags = {f: z.Bool('input_' + f) for f in BITS}
    unknown = set()
    families = {r: (r, 32) for r in REGS}
    families.update(ax=('eax', 16), cx=('ecx', 16), dx=('edx', 16))
    def read(i, operand):
        if operand.type == d.X86_OP_IMM:
            return z.BitVecVal(operand.imm & ((1 << (operand.size * 8)) - 1), operand.size * 8)
        assert operand.type == d.X86_OP_REG
        family, width = families[i.reg_name(operand.reg)]
        return regs[family] if width == 32 else z.Extract(width - 1, 0, regs[family])
    def write(i, operand, value):
        family, width = families[i.reg_name(operand.reg)]
        assert family != 'esp'
        regs[family] = value if width == 32 else z.Concat(z.Extract(31, width, regs[family]), value)
    def defined(name, expression):
        flags[name] = expression
        unknown.discard(name)
    def undefined(name, index):
        flags[name] = z.Bool(prefix + '_undefined_' + name + '_' + str(index))
        unknown.add(name)
    def szp(value):
        defined('ZF', value == 0)
        defined('SF', z.Extract(value.size()-1, value.size()-1, value) == 1)
        parity = z.BoolVal(False)
        for bit in range(8):
            parity = z.Xor(parity, z.Extract(bit, bit, value) == 1)
        defined('PF', z.Not(parity))
    ins = list(d.MD.disasm(raw, 0))
    assert sum(i.size for i in ins) == len(raw)
    for index, i in enumerate(ins):
        op = i.mnemonic
        assert op in ('mov', 'and', 'xor', 'shl', 'shr', 'cmp', 'add')
        assert not any(p not in (0, 0x66) for p in i.prefix)
        a, b = i.operands
        x, y = read(i, a), read(i, b)
        width = x.size()
        if op == 'mov':
            write(i, a, y)
            continue
        if op in ('shl', 'shr'):
            assert b.type == d.X86_OP_IMM
            count = b.imm & 31
            assert 1 < count < width  # The actual seven use 16 and 31.
            value = x << count if op == 'shl' else z.LShR(x, count)
            write(i, a, value)
            szp(value)
            defined('CF', z.Extract(width-count, width-count, x) == 1 if op == 'shl'
                    else z.Extract(count-1, count-1, x) == 1)
            undefined('AF', index)
            undefined('OF', index)
            continue
        assert y.size() == width
        if op in ('and', 'xor'):
            value = x & y if op == 'and' else x ^ y
            write(i, a, value)
            szp(value)
            defined('CF', z.BoolVal(False))
            defined('OF', z.BoolVal(False))
            undefined('AF', index)
        else:
            value = x - y if op == 'cmp' else x + y
            if op == 'add':
                write(i, a, value)
            szp(value)
            defined('CF', z.ULT(x, y) if op == 'cmp' else z.ULT(value, x))
            sx, sy, sv = [z.Extract(width-1, width-1, v) == 1 for v in (x, y, value)]
            defined('OF', z.And(sx != sy, sv != sx) if op == 'cmp' else z.And(sx == sy, sv != sx))
            defined('AF', z.Extract(4, 4, x ^ y ^ value) == 1)
    return regs, flags, unknown


def prove(candidate, continuation):
    old = bytes.fromhex(candidate['old_bytes']) + continuation
    new = bytes.fromhex(candidate['new_bytes']) + continuation
    a, af, au = independent_model(old, 'old')
    b, bf, bu = independent_model(new, 'new')
    assert not (au | bu), 'Do not equate undefined flags'
    difference = z.Or(*([a[r] != b[r] for r in REGS] + [af[f] != bf[f] for f in BITS]))
    solver = z.Solver()
    solver.set(timeout=10000)
    solver.add(difference)
    query = OUT / 'proofs' / ('candidate-%d.smt2' % candidate['id'])
    query.write_text(solver.to_smt2(), encoding='utf-8')
    answer = str(solver.check())
    assert answer == 'unsat', (candidate['id'], answer)
    return dict(result='UNSAT', query=str(query), sha256=sha_file(query),
                all_eight_GPRs=True, all_six_arithmetic_flags_defined_and_equal=True,
                undefined_flags_assumed_equal=False, continuation=continuation.hex())


def execute(raw, start, end, values, flags, fault=False):
    u = Uc(UC_ARCH_X86, UC_MODE_32)
    page = start & ~4095
    assert page == (end + 5) & ~4095
    u.mem_map(page, 4096)
    u.mem_write(start, raw)
    if fault:
        u.mem_write(end, b'\xa1\x00\x00\x00\x30')  # MOV EAX,[unmapped 0x30000000]
    for name in REGS:
        u.reg_write(UCREGS[name], values[name])
    u.reg_write(ux.UC_X86_REG_EFLAGS, flags)
    events = []
    def invalid(cpu, kind, address, size, value, _):
        events.append(dict(kind=kind, address=address, size=size,
                           eip=cpu.reg_read(ux.UC_X86_REG_EIP),
                           flags=cpu.reg_read(ux.UC_X86_REG_EFLAGS),
                           registers={r: cpu.reg_read(UCREGS[r]) for r in REGS}))
        return False
    u.hook_add(UC_HOOK_MEM_INVALID, invalid)
    # Unicorn returned inconsistent CF in the first continuous fault stream.
    # Keep that issue explicit; these split tests are supplemental evidence.
    u.emu_start(start, end, count=64)
    u.reg_read(ux.UC_X86_REG_EFLAGS)
    try:
        if fault:
            u.emu_start(end, end + 5, count=2)
    except UcError:
        if not fault or not events:
            raise
    assert bool(events) == fault
    return dict(registers={r: u.reg_read(UCREGS[r]) for r in REGS},
                flags=u.reg_read(ux.UC_X86_REG_EFLAGS),
                eip=u.reg_read(ux.UC_X86_REG_EIP), faults=events)


def differential(candidate, p, continuation):
    old = bytes.fromhex(candidate['old_bytes'])
    new = bytes.fromhex(candidate['new_bytes'])
    # This retains continuation/fault PCs for validation only. It is not a
    # deployment recommendation and its padding is not reclaimed free space.
    padded = new + b'\x90' * (len(old) - len(new))
    start = 0x1000000 + candidate['rva']
    end = start + len(old) + len(continuation)
    rng = random.Random(45000 + candidate['id'])
    edges = (0, 1, 0xffff, 0x10000, 0x7fffffff, 0x80000000, 0xffffffff,
             0x8000ffff, 0xffff0000, 0x400, 0x800, 0xc00)
    count = 0
    for seed in range(320):
        values = {r: rng.getrandbits(32) for r in REGS}
        if seed < len(edges) * 8:
            values[REGS[seed % 8]] = edges[seed // 8]
        # All 64 input combinations of arithmetic status flags, DF in both states.
        flags = 0x202 | sum((1 << bit) for n, bit in enumerate(BITS.values()) if seed & (1 << n))
        if seed & 64:
            flags |= 0x400
        for fault in (False, True):
            a = execute(old + continuation, start, end, values, flags, fault)
            b = execute(padded + continuation, start, end, values, flags, fault)
            assert a == b, (candidate['id'], seed, fault, a, b)
            count += 1
    return dict(status='PASS', cases=count, fault_cases=count//2,
                full_EFLAGS_and_GPRs=True, continuation_and_fault_PC_equal=True,
                fault_injected_after_explicit_endpoint_materialization=True,
                continuous_stream_exception_validation=False,
                fixture_padding_not_an_integrated_optimization=True)


def validate_media(rows):
    manifest = json.loads((R / 'reports/iteration43-iso.json').read_text())
    iso = Path(manifest['iso'])
    assert sha_file(iso) == manifest['sha256']
    inventory = json.loads((R / 'reports/strength-v42/exhaustive/current-media.json').read_text())
    locations = {m['sha256']: m['locations'] for m in inventory['modules']}
    cd = media.pycdlib.PyCdlib()
    cd.open(str(iso))
    verified = []
    try:
        for digest in dict.fromkeys(c['sha256'] for c in rows):
            module = next(c['module'] for c in rows if c['sha256'] == digest)
            for index, location in enumerate(locations[digest]):
                path = location['container'][0]
                buf = io.BytesIO()
                cd.get_file_from_iso_fp(buf, iso_path=path)
                raw = buf.getvalue()
                member = location['member']
                work = OUT / 'media' / (digest[:16] + '-' + str(index))
                work.mkdir(parents=True, exist_ok=True)
                if member or path.endswith('_'):
                    inp = work / Path(path).name
                    inp.write_bytes(raw)
                    target = work / 'expanded'
                    target.mkdir(exist_ok=True)
                    args = ['C:/Windows/System32/expand.exe']
                    args += ['-F:' + member, str(inp), str(target)] if member else [str(inp), str(target / module)]
                    result = subprocess.run(args, capture_output=True, timeout=90, creationflags=0x08000000)
                    assert result.returncode == 0, result.stdout
                    outputs = list(target.iterdir())
                    assert len(outputs) == 1
                    found = sha_file(outputs[0])
                else:
                    found = d.sha(raw)
                assert found == digest, (module, path, found, digest)
                verified.append(dict(module=module, iso_path=path, member=member, sha256=found))
    finally:
        cd.close()
    return dict(iso=str(iso), iso_sha256=manifest['sha256'], exact_payload_copies=verified)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'proofs').mkdir(exist_ok=True)
    rows = candidates()
    dump(OUT / 'emulator-discrepancy.json', dict(
        status='UNRESOLVED_CONTINUOUS_STREAM_EMULATOR_DISCREPANCY',
        engine='Unicorn 2.1.4', candidate=1, seed=0,
        old_fault_EFLAGS='0x286', new_fault_EFLAGS='0x287',
        expected_CF_from_unsigned_CMP=1,
        evidence='Continuous differential at 0x10cafb6: equal GPRs and fault PC 0x10cafc4, different CF.',
        split_endpoint_old_EFLAGS='0x287', split_endpoint_new_EFLAGS='0x287',
        resolution='Split tests do not clear the continuous-stream integration gate.',
        hardware_or_guest_fault_context_validation_required=True))
    hashes_before = {c['source']: sha_file(c['source']) for c in rows}
    current = validate_media(rows)
    result = []
    cache = {}
    unique = {}
    for c in rows:
        print('Checking proposal', c['id'], c['module'], hex(c['rva']), flush=True)
        raw = Path(c['source']).read_bytes()
        assert d.sha(raw) == c['sha256']
        if c['sha256'] not in cache:
            p = d.pefile.PE(data=raw)
            cache[c['sha256']] = (p, static_index(p, c['sha256']))
        p, (rooted, ambiguous, data, unknown, targets, relocs) = cache[c['sha256']]
        old = bytes.fromhex(c['old_bytes'])
        assert p.get_data(c['rva'], len(old)) == old
        instructions = list(d.MD.disasm(old, c['rva']))
        assert all(i.address in rooted and i.address not in ambiguous for i in instructions)
        assert not any(c['rva'] < hi and c['end'] > lo for lo, hi in data + forbidden_windows(c['module']))
        continuation = b''.join(bytes.fromhex(g['bytes']) for g in c['flag_proof']['instructions'])
        assert p.get_data(c['end'], len(continuation)) == continuation
        proof = prove(c, continuation)
        tests = differential(c, p, continuation)
        # Identify the single deleted instruction, rather than double-count
        # overlapping windows as distinct opportunities.
        new = bytes.fromhex(c['new_bytes'])
        deletions = [i for i in instructions if old[:i.address-c['rva']] + old[i.address-c['rva']+i.size:] == new]
        assert len(deletions) == 1
        deleted = deletions[0]
        site = (c['sha256'], deleted.address)
        unique.setdefault(site, dict(module=c['module'], sha256=c['sha256'],
                                    rva=deleted.address, bytes=deleted.bytes.hex(),
                                    asm=deleted.mnemonic+' '+deleted.op_str,
                                    saving_if_compacted=deleted.size, proposals=[]))['proposals'].append(c['id'])
        assert not any(c['rva'] < t < c['end'] for t in targets)
        assert not any(c['rva'] < at+4 and c['end'] > at for at in relocs)
        # Verify every retained original instruction address can remain an
        # entry when only the redundant instruction is replaced by NOPs.
        nop_old = bytearray(old)
        offset = deleted.address-c['rva']
        nop_old[offset:offset+deleted.size] = b'\x90'*deleted.size
        entry_cases = 0
        for i in instructions:
            off = i.address-c['rva']
            s = 0x1000000+i.address
            e = 0x1000000+c['end']+len(continuation)
            values = {r: 0x9374a5c1 ^ (index*0x1234567) for index, r in enumerate(REGS)}
            a = execute(old[off:]+continuation, s, e, values, 0xed7)
            b = execute(bytes(nop_old[off:])+continuation, s, e, values, 0xed7)
            assert a == b, (c['id'], i.address, 'original entry')
            entry_cases += 1
        result.append(dict(id=c['id'], module=c['module'], rva=c['rva'], end=c['end'],
                           source=c['source'], source_sha256=c['sha256'],
                           old_bytes=c['old_bytes'], proposed_bytes=c['new_bytes'],
                           proof=proof, execution=tests, original_entry_cases=entry_cases,
                           static_checks=dict(rooted_code=True, no_interior_known_entries=True,
                             no_relocations_or_PE_data_or_existing_patch_overlap=True,
                             all_checks_within_one_code_page=True,
                             unresolved_indirect_edges_in_image=len(unknown)),
                           verdict='FUNCTIONALLY_VALID_NOT_APPROVED_FOR_MEDIA_INTEGRATION',
                           deployment_blockers=[
                             'Shorter replacement changes later instruction addresses; deleting PE bytes is invalid.',
                             'NOP layout preserves offsets but does not reclaim bytes and adds executed instructions.',
                             'Existing original-486-and-above route must be preserved by a proved CPU selector.',
                             'Continuous fault stream has an unresolved Unicorn CF discrepancy; split tests are supplemental.',
                             'No measured 386 benefit or Windows 2000 guest validation for this rewrite.']))
        print('Validated proposal', c['id'], c['module'], hex(c['rva']), flush=True)
    assert {path: sha_file(path) for path in hashes_before} == hashes_before
    assert sha_file(current['iso']) == current['iso_sha256']
    sites = list(unique.values())
    report = dict(status='VALIDATION_COMPLETE_NO_MEDIA_CHANGES', proposals=result,
                  proposals_checked=len(result), independent_SMT_proofs=len(result),
                  differential_cases=sum(x['execution']['cases'] for x in result),
                  fault_cases=sum(x['execution']['fault_cases'] for x in result),
                  original_entry_cases=sum(x['original_entry_cases'] for x in result),
                  unique_sites=sites, unique_site_count=len(sites),
                  duplicate_proposals=len(result)-len(sites),
                  theoretical_compacted_bytes=sum(x['saving_if_compacted'] for x in sites),
                  actual_reclaimed_bytes=0, approved_for_ISO_integration=0,
                  exact_v43_media=current, ISO_and_source_binaries_unchanged=True,
                  SMT_model_independent_of_v43_model=True, all_defined_386_instructions=True,
                  emulator_not_physical_386=True, guest_boot_not_performed=True,
                  continuous_fault_stream_gate='UNRESOLVED_UNICORN_CF_DISCREPANCY',
                  scope='Validate these seven frozen proposals; no additional search, binary or ISO build.')
    dump(OUT / 'validation.json', report)
    lines = ['# Validación de las siete propuestas booleanas de Windows 2000', '',
             'Resultado: las siete pasan equivalencia funcional. Representan cuatro sitios únicos.', '',
             '| Propuestas | Módulo | RVA eliminado | Operación redundante | Bytes teóricos |',
             '|---|---|---|---|---|']
    for site in sites:
        lines.append('| %s | %s | `0x%X` | `%s` | %d |' % (
            ', '.join(map(str, site['proposals'])), site['module'], site['rva'],
            site['asm'], site['saving_if_compacted']))
    lines += ['', 'Se aprobaron siete pruebas SMT independientes, %d comparaciones de ejecución, '
              '%d casos de fallo de memoria y %d entradas en límites originales de instrucción.' % (
              report['differential_cases'], report['fault_cases'], report['original_entry_cases']), '',
              'Los bytes se verificaron contra la ISO v43, incluidas las copias de ambos núcleos '
              'en SP4.CAB. La variante concreta de MSVCRT analizada está en I386/WIN9XUPG; '
              'estos resultados no autorizan aplicarla a otras variantes de MSVCRT.', '',
              'Los 18 bytes son un ahorro teórico al compactar cuatro sitios, no espacio libre '
              'disponible: compactar altera direcciones; rellenar con NOP conserva las direcciones '
              'pero agrega instrucciones ejecutadas. El ensayo con NOP fue únicamente una prueba '
              'de disposición y entradas, no una propuesta de integración.', '',
              'Ninguna se aprueba todavía para la ISO. Para integrarlas hace falta resolver la '
              'disposición sin regresión de rendimiento, conservar la ruta original en 486 y '
              'superiores mediante selección de CPU, y validar en Windows 2000. No se modificó '
              'ninguna ISO, binario fuente ni VM. No se afirmó mejora de rendimiento.', '',
              'La primera prueba de fallo continuo detectó una discrepancia de CF en Unicorn '
              '2.1.4 (0x286 frente a 0x287). Al detener y materializar el estado antes de la '
              'carga que falla, ambas secuencias conservan 0x287, como exige CMP. Los casos '
              'de fallo del informe usan esta ejecución dividida y no equivalen a una prueba '
              'continua en Windows o hardware. Se conserva la discrepancia en '
              'emulator-discrepancy.json como condición pendiente de integración.', '',
              'Los flags indefinidos no se igualaron por suposición: se incluyó la continuación '
              'original hasta su sobrescritura definida (SHR/ADD o CMP en MSVCRT). Los resultados '
              'no establecen equivalencia de contextos de depuración paso a paso ni de puntos '
              'de interrupción asíncronos entre instrucciones distintas.', '',
              'Reproducir: `python validate_boolean_candidates_v45.py` desde la carpeta del proyecto.', '']
    (OUT / 'RESULTADO-ES.md').write_text('\n'.join(lines), encoding='utf-8')
    print('COMPLETE', len(result), 'proposals;', len(sites), 'unique sites;',
          report['differential_cases'], 'differentials;', report['original_entry_cases'], 'entry checks', flush=True)


if __name__ == '__main__':
    main()
