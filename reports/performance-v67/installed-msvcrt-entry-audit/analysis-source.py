"""Source-specific PE/CFG audit of the proposed mapper, without changing a DLL."""
import collections
import hashlib
import json
import struct
from pathlib import Path

from portable_arithmetic_proofs_v56 import dependency
from recover_windows_v57x import FAT16
from v67_common import BASE, OUT, admit, sha


def main():
    folder = OUT / 'installed-msvcrt-entry-audit'
    assert not folder.exists()
    admit(4 << 20)
    folder.mkdir()
    (folder / 'analysis-source.py').write_bytes(Path(__file__).read_bytes())
    fs = FAT16(BASE / 'disk.img')
    try:
        raw = fs.content('/WINNT.1/SYSTEM32/MSVCRT.DLL')
    finally:
        fs.close()
    digest = hashlib.sha256(raw).hexdigest()
    assert digest == '0a94de325d750e80463ea40e2731177f0f192fd1d7ce5807b185bb34f62af3f3'
    pefile, cs = dependency('pefile'), dependency('capstone')
    pe = pefile.PE(data=raw)
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32)
    md.detail = True
    mapped = pe.get_memory_mapped_image()
    base = pe.OPTIONAL_HEADER.ImageBase
    executable = [(s.VirtualAddress, s.VirtualAddress + s.Misc_VirtualSize)
                  for s in pe.sections if s.Characteristics & 0x20000000]
    is_code = lambda at: any(lo <= at < hi for lo, hi in executable)
    owned = lambda at: 0x1f14 <= at < 0x1f87 or 0x120b3 <= at < 0x120f5
    candidate_path = OUT / 'installed-msvcrt-fullstate-adaptation/candidate.json'
    candidate = json.loads(candidate_path.read_text())
    code = bytes.fromhex(candidate['code'])
    assert candidate['installed_image_SHA256'] == digest and len(code) == 115
    old = pe.get_data(0x1f14, len(code))
    changed = {0x1f14 + i for i, (a, b) in enumerate(zip(old, code)) if a != b}
    proof_path = OUT / 'installed-msvcrt-adaptation-contract/contract.json'
    proof = json.loads(proof_path.read_text())
    assert proof['adaptation']['candidate_SHA256'] == sha(candidate_path)
    assert proof['status'] == 'INSTALLED_ADAPTATION_FULL_GPR_DEFINED_FLAGS_PASS_MEMORY_ENTRY_WINDOWS_GATES_OPEN'
    source_nodes = {i['RVA']: i for i in proof['source_instructions']}
    roots = collections.defaultdict(list)
    roots[pe.OPTIONAL_HEADER.AddressOfEntryPoint].append('PE entry')
    exports = []
    for symbol in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        item = dict(RVA=symbol.address, ordinal=symbol.ordinal,
                    name=symbol.name.decode(errors='replace') if symbol.name else None,
                    forwarded=bool(symbol.forwarder))
        exports.append(item)
        if not symbol.forwarder and is_code(symbol.address):
            roots[symbol.address].append('export:' + str(item['name']))
    relocations, pointer_targets, patch_fixups = [], [], []
    for block in getattr(pe, 'DIRECTORY_ENTRY_BASERELOC', []):
        for item in block.entries:
            if item.type == 0:
                continue
            assert item.type == 3, ('Unsupported relocation', item.type)
            value = struct.unpack('<I', pe.get_data(item.rva, 4))[0]
            target = value - base
            record = dict(storage_RVA=item.rva, target_RVA=target)
            relocations.append(record)
            if is_code(target):
                roots[target].append('HIGHLOW pointer at ' + hex(item.rva))
            if owned(target):
                pointer_targets.append(record)
            if changed.intersection(range(item.rva, item.rva + 4)):
                patch_fixups.append(record)
    # Overapproximate direct reachability from exports, entry and relocated code pointers.
    # Indirect transfers are retained as unresolved, never silently deemed exhaustive.
    todo = list(roots)
    nodes, references, indirect = {}, [], []
    while todo:
        pc = todo.pop()
        if pc in nodes or not is_code(pc):
            continue
        ins = next(md.disasm(mapped[pc:pc + 15], pc, count=1), None)
        if ins is None:
            continue
        nodes[pc] = ins
        branch = ins.group(cs.CS_GRP_JUMP) or ins.group(cs.CS_GRP_CALL)
        stop = ins.group(cs.CS_GRP_RET) or ins.group(cs.CS_GRP_IRET)
        if branch:
            if len(ins.operands) == 1 and ins.operands[0].type == cs.x86.X86_OP_IMM:
                dest = ins.operands[0].imm & 0xffffffff
                todo.append(dest)
                if owned(dest):
                    references.append(dict(RVA=pc, bytes=ins.bytes.hex(), text=ins.mnemonic+' '+ins.op_str,
                                           target_RVA=dest, source_owned=owned(pc)))
            else:
                indirect.append(dict(RVA=pc, text=ins.mnemonic+' '+ins.op_str))
        if not stop and ins.mnemonic not in ['jmp', 'ljmp', 'int3', 'hlt']:
            fall = pc + ins.size
            if owned(fall) and not owned(pc):
                references.append(dict(RVA=pc, bytes=ins.bytes.hex(), text=ins.mnemonic+' '+ins.op_str,
                                       target_RVA=fall, source_owned=False, fallthrough=True))
            todo.append(fall)
    # Independent byte-offset near-branch scan. Non-boundary hits are kept explicitly.
    near_hits = []
    for lo, hi in executable:
        for pc in range(lo, hi):
            op = mapped[pc]
            if op in (0xe8, 0xe9) and pc + 5 <= hi:
                size, disp = 5, struct.unpack_from('<i', mapped, pc + 1)[0]
            elif op == 0x0f and pc + 6 <= hi and 0x80 <= mapped[pc+1] <= 0x8f:
                size, disp = 6, struct.unpack_from('<i', mapped, pc + 2)[0]
            else:
                continue
            dest = (pc + size + disp) & 0xffffffff
            if owned(dest):
                near_hits.append(dict(RVA=pc, target_RVA=dest, bytes=mapped[pc:pc+size].hex(),
                                      rooted_instruction_boundary=pc in nodes,
                                      source_owned=owned(pc)))
    external = [x for x in references if not x['source_owned']]
    embedded_debug = []
    for item in getattr(pe, 'DIRECTORY_ENTRY_DEBUG', []):
        embedded_debug.append(dict(type=item.struct.Type, RVA=item.struct.AddressOfRawData,
                                   file_offset=item.struct.PointerToRawData, bytes=item.struct.SizeOfData,
                                   parsed=str(getattr(item, 'entry', None))))
    exports_in_owned = [x for x in exports if owned(x['RVA'])]
    caller = []
    for ins in md.disasm(mapped[0x1edf:0x1f14], 0x1edf):
        caller.append(dict(RVA=ins.address, bytes=ins.bytes.hex(), text=ins.mnemonic+' '+ins.op_str))
    assert bytes.fromhex(''.join(x['bytes'] for x in caller)) == mapped[0x1edf:0x1f14]
    assert [(x['RVA'], x['target_RVA']) for x in external] == [(0x1eeb, 0x1f14)]
    assert not exports_in_owned and not pointer_targets and not patch_fixups
    assert set(source_nodes).issubset(nodes)
    result = dict(status='INSTALLED_SOURCE_DIRECT_ENTRY_AND_FIXUP_AUDIT_PASS_INDIRECT_DEBUG_RUNTIME_OPEN',
                  source_SHA256=digest, candidate_SHA256=sha(candidate_path), proof_SHA256=sha(proof_path),
                  analysis_source_SHA256=sha(Path(__file__)), image_base=base,
                  changed_byte_count=len(changed), changed_byte_RVAs=sorted(changed),
                  proposed_hot_range=[0x1f14,0x1f87], untouched_owned_cold_range=[0x120b3,0x120f5],
                  proposed_code_bytes=len(code), original_hot_bytes=len(old),
                  actual_file_or_page_reduction_bytes=0, cold_bytes_not_reclaimed=66,
                  code_fetch_pages_old=sorted({pc//4096 for pc in source_nodes}),
                  code_fetch_pages_new=[0x1f14//4096],
                  rooted_instruction_count=len(nodes), root_count=len(roots),
                  roots_in_owned={hex(pc):why for pc,why in roots.items() if owned(pc)},
                  all_rooted_direct_references_to_owned=references,
                  external_rooted_direct_entries=external,
                  independent_near_branch_byte_scan=near_hits,
                  nonboundary_near_hits_not_proven_entries=[x for x in near_hits if not x['rooted_instruction_boundary']],
                  exports_in_owned=exports_in_owned, HIGHLOW_pointers_to_owned=pointer_targets,
                  changed_byte_fixups=patch_fixups, embedded_debug=embedded_debug,
                  embedded_FPO_directory_present=any(x['type']==3 for x in embedded_debug),
                  external_PDB_not_loaded_or_certified=True,
                  caller_instructions=caller, first_post_call_flag_definition_RVA=0x1ef7,
                  no_post_call_AF_read_before_flag_kill=True,
                  unresolved_indirect_transfer_count=len(indirect), indirect_global_entry_closure=False,
                  limitations=['Direct CFG and HIGHLOW coverage is not a proof of every computed/external entry.',
                               'No embedded FPO table found; external CodeView/PDB compatibility is not certified.',
                               'Old cold code retained unchanged and not reclaimed.',
                               'Memory, Windows recovery/debug/API/cost/stability gates remain separate.'],
                  binary_modified=False, system_integration_admitted=False)
    (folder/'unresolved-indirect-transfers.json').write_text(json.dumps(indirect,indent=2))
    (folder/'audit.json').write_text(json.dumps(result,indent=2))
    print(result['status'], 'instructions',len(nodes),'external',external,'nonboundary near hits',len(result['nonboundary_near_hits_not_proven_entries']))
    return result


if __name__ == '__main__':
    main()
