"""Prioritize the two exact KERNEL32 CAS #UD sites; retain every handler.

This is a dispatch optimization, not a replacement for a generic CAS. Existing
family-3 / UP / Ring-3 admission, opcode, memory, COW and failure-writeback
checks all execute unchanged. Neither DLLs nor drivers acquire new patches.
"""
import copy, json, struct
import direct_386_backend as d
from pe_append_raw_v35 import checksum

R = d.R
PARENT = R / 'installer-v34'  # v35 explicitly retained these exact kernels.
OUT = R / 'installer-v36'
IPS = (0x7c57b608, 0x7c57b609)


def destination(p, m, ip):
    blob = p.get_data(m['shim_rva'], m['shim_size'])
    needle = b'\x3d' + struct.pack('<I', ip)
    positions = [n for n in range(len(blob)) if blob.startswith(needle, n)]
    assert len(positions) == 1, (hex(ip), positions)
    at = m['shim_rva'] + positions[0]
    ins = list(d.MD.disasm(p.get_data(at, 11), at))
    assert len(ins) == 2 and ins[0].mnemonic == 'cmp' and ins[1].mnemonic == 'je'
    return ins[1].operands[0].imm


def build(name):
    old = (PARENT / name).read_bytes()
    m = json.loads((PARENT / (name + '.manifest.json')).read_text())
    assert d.sha(old) == m['output_sha256']
    p = d.pefile.PE(data=old)
    # Locate the unconditional jump immediately following the exact CS gate.
    prefix = list(d.MD.disasm(p.get_data(m['shim_rva'], 90), m['shim_rva']))
    cs = next(n for n, i in enumerate(prefix) if i.mnemonic == 'cmp' and i.op_str == 'word ptr [ebp + 0x6c], 0x1b')
    assert prefix[cs+1].mnemonic == 'jne' and prefix[cs+2].mnemonic == 'jmp'
    branch = prefix[cs+2]
    assert branch.size == 5
    root = branch.operands[0].imm
    handlers = [destination(p, m, ip) for ip in IPS]
    start = m['shim_rva'] + m['shim_size']
    text = ';'.join([f'cmp eax,{ip}; je {target}' for ip, target in zip(IPS, handlers)] + [f'jmp {root}'])
    code = d.asm(text, start)
    assert len(code) == 27 and start + len(code) < m['stats_rva']
    tail_off = p.get_offset_from_rva(start)
    assert not any(old[tail_off:tail_off+len(code)])
    off = p.get_offset_from_rva(branch.address)
    out = bytearray(old)
    out[off:off+5] = d.jump(branch.address, start)
    out[tail_off:tail_off+len(code)] = code
    co = p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
    struct.pack_into('<I', out, co, checksum(bytes(out)))
    allowed = [(off, off+5), (tail_off, tail_off+len(code)), (co, co+4)]
    assert len(out) == len(old)
    assert all(any(lo <= n < hi for lo, hi in allowed) for n, (a, b) in enumerate(zip(old, out)) if a != b)
    q = d.pefile.PE(data=bytes(out), fast_load=True)
    assert q.verify_checksum() and q.OPTIONAL_HEADER.SizeOfImage == p.OPTIONAL_HEADER.SizeOfImage
    assert q.OPTIONAL_HEADER.DATA_DIRECTORY[5].get_file_offset() == p.OPTIONAL_HEADER.DATA_DIRECTORY[5].get_file_offset()
    assert out[p.OPTIONAL_HEADER.DATA_DIRECTORY[5].get_file_offset():p.OPTIONAL_HEADER.DATA_DIRECTORY[5].get_file_offset()+8] == old[p.OPTIONAL_HEADER.DATA_DIRECTORY[5].get_file_offset():p.OPTIONAL_HEADER.DATA_DIRECTORY[5].get_file_offset()+8]
    meta = dict(parent_path=str(PARENT/name), parent_sha256=d.sha(old),
                dispatch_branch_rva=branch.address, old_root_rva=root,
                shortcut_rva=start, shortcut_bytes=code.hex(),
                sites=[dict(eip=ip, handler_rva=h) for ip,h in zip(IPS, handlers)],
                allowed_delta_file_ranges=allowed,
                all_existing_handler_and_selector_bytes_unchanged=True,
                general_user_dispatch_miss_overhead_instructions=5,
                scope='Exact preferred-base KERNEL32 CAS sites only; retains #UD and all existing guards')
    m = copy.deepcopy(m)
    m.update(shim_size=start+len(code)-m['shim_rva'], output_sha256=d.sha(out), v36_compareexchange_dispatch=meta)
    (OUT/name).write_bytes(out)
    (OUT/(name+'.manifest.json')).write_text(json.dumps(m,indent=2)+'\n')
    return dict(name=name, path=str(OUT/name), sha256=d.sha(out), **meta)


def main():
    assert not OUT.exists(), 'Never overwrite a prior iteration'
    OUT.mkdir()
    rows = [build(n) for n in ('ntoskrnl.exe','ntkrnlmp.exe')]
    report = dict(status='BUILT_NOT_YET_TESTED', kernels=rows, dlls_changed=False,
                  drivers_changed=False, cpu_selection_changed=False, vm_modified=False,
                  rejected=['Blind XCHG for conditional CAS', 'Ring-3 CLI/STI or a private spinlock',
                            'Unfenced load-only failed-CAS shortcut', 'Unproved loop algebra with observable return/scratch values'])
    (OUT/'compareexchange.json').write_text(json.dumps(report,indent=2)+'\n')
    for row in rows:print(row['name'],row['sha256'],flush=True)


if __name__ == '__main__':main()
