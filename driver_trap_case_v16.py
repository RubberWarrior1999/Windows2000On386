"""Shared hardware-frame differential case extracted from the proven W2K trap test.

The runner supplies exact kernel globals and records each case; no VM access.
"""
def actual_trap_case(item, seed, loader_mode='runtime'):
    assert loader_mode in ('runtime', 'stale_boot', 'early_boot', 'partial_runtime')
    driver = item.get('domain') == 'driver'
    driver_base = selected_driver_base
    ip = (driver_base if driver else item['preferred_base']) + item['rva']
    code = bytes.fromhex(item['bytes'])
    cx8 = item['op'] == 'cmpxchg8b'
    width = 8 if cx8 else 4
    oldhi = 1985229328 ^ seed
    stack, gdt, kpcr, ustack, teb, thread, data = (805306368, 838860800, 4292866048, 872415232, 889192448, 905969664, 922747176)
    values = dict(eax=305419896, ecx=2299671638, edx=591751049, ebx=2882400001, esp=ustack + 61440, ebp=324478056, esi=610800471, edi=2557891634)
    if driver:
        values['esp'] = stack + 61440
    values[item.get('source_register', 'eax')] = [0, 1, 4294967295, 2147483647, 2147483648, 17, 305419896, 255][seed]
    ea = None
    old = [0, 4294967295, 1, 2147483648, 2147483647, 4294967294, 305419896, 256][seed]
    if 'memory' in item:
        mem = item['memory']
        b = mem['base']
        idx = mem['index']
        disp = mem['displacement']
        scale = mem['scale']
        if idx and idx != 'esp':
            values[idx] = 0
        if b and b != 'esp':
            values[b] = ((data - disp) // (scale + 1) if b == idx else data - disp - (values.get(idx, 0) * scale if idx else 0)) & 4294967295
        ea = disp + (values[b] if b else 0) + (values[idx] * scale if idx else 0) & 4294967295
        if cx8:
            values['eax'] = old ^ (2147483648 if seed % 4 in [1, 3] else 0)
            values['edx'] = oldhi ^ (2147483648 if seed % 4 in [2, 3] else 0)
        if item['op'] == 'cmpxchg':
            if b == 'eax' or idx == 'eax':
                old = values['eax'] if seed % 2 == 0 else values['eax'] ^ 2147483648
            else:
                values['eax'] = old if seed % 2 == 0 else old ^ 2147483648
    elif item['op'] == 'cmpxchg':
        old = values[item['dest_register']]
        values['eax'] = old if seed % 2 == 0 else old ^ 2147483648
    flags = 514 | [0, 2261, 1024, 3285, 64, 2048, 21, 1168][seed]
    def fresh(patched=False):
        u = Uc(UC_ARCH_X86, UC_MODE_32)
        mapped = set()
        if patched:
            u.ctl_set_cpu_model(UC_CPU_X86_486)

        def mapping(at, n):
            map_unmapped_pages(u, mapped, at, n)
        mapping(ip, len(code))
        u.mem_write(ip, code)
        mapping(stack if driver else ustack, 65536)
        if ea is not None:
            mapping(ea, width)
            u.mem_write(ea, struct.pack('<II', old, oldhi) if cx8 else struct.pack('<I', old))
        for n, r in regs.items():
            u.reg_write(r, values[n])
        u.reg_write(UC_X86_REG_EFLAGS, flags)
        return (u, mapping)
    reference, _ = fresh()
    reference.emu_start(ip, ip + len(code), count=1)
    expected = {n: reference.reg_read(r) for n, r in regs.items()}
    wantedflags = reference.reg_read(UC_X86_REG_EFLAGS)
    wantedmem = bytes(reference.mem_read(ea, width)) if ea is not None else None
    u, mapping = fresh(True)
    mapping(BASE, len(payload))
    u.mem_write(BASE, payload)
    for a, n in [(stack, 65536), (gdt, 4096), (kpcr, 4096), (teb, 4096), (thread, 4096)]:
        mapping(a, n)
    for a, b in {8: descriptor(0, 154), 16: descriptor(0, 146), 24: descriptor(0, 250), 32: descriptor(0, 242), 48: descriptor(kpcr, 146), 56: descriptor(teb, 242)}.items():
        u.mem_write(gdt + a, b)
    u.reg_write(UC_X86_REG_GDTR, (0, gdt, 4095, 0))
    for r, v in [(UC_X86_REG_CS, 8), (UC_X86_REG_SS, 16), (UC_X86_REG_DS, 16 if driver else 35), (UC_X86_REG_ES, 16 if driver else 35), (UC_X86_REG_FS, 48 if driver else 59), (UC_X86_REG_GS, 0)]:
        u.reg_write(r, v)
    u.mem_write(kpcr, struct.pack('<III', 4294967295, stack + 65536, stack))
    u.mem_write(kpcr + 292, struct.pack('<I', thread))
    u.mem_write(kpcr + 312, b'\x03')
    u.mem_write(BASE + ex['KeNumberProcessors'], b'\x01')
    u.mem_write(BASE + ex['MmUserProbeAddress'], struct.pack('<I', 2147418112))
    for va in [ip] + ([ea] if ea is not None else []):
        pde = 3224371200 + (va >> 22) * 4
        pte = 3221225472 + (va >> 10 & 4194300)
        mapping(pde, 4)
        mapping(pte, 4)
        u.mem_write(pde, struct.pack('<I', 16777223))
        u.mem_write(pte, struct.pack('<I', 17825799))
    if driver:
        head = BASE + loader_head_rva
        loader = 0xff0ba000
        buf = 0xff0bc000
        mapping(loader, 4096)
        mapping(buf, 4096)

        def put(a, v):
            u.mem_write(a, struct.pack('<I', v))
        if loader_mode == 'runtime':
            put(BASE + ex['KeLoaderBlock'], 0)
            target_head = head
        else:
            boot_head = thread + 12288
            boot_entry = thread + 16384
            mapping(boot_head, 4096)
            mapping(boot_entry, 4096)
            put(BASE + ex['KeLoaderBlock'], boot_head)
            if loader_mode == 'early_boot':
                put(head, head)
                put(head + 4, head)
                target_head = boot_head
            elif loader_mode == 'stale_boot':
                put(boot_head, boot_entry)
                put(boot_head + 4, boot_entry)
                put(boot_entry, boot_head)
                put(boot_entry + 4, boot_head)
                put(boot_entry + 24, driver_base - 0x200000)
                put(boot_entry + 32, 0x1000)
                target_head = head
            else:
                put(head, boot_entry)
                put(head + 4, boot_entry)
                put(boot_entry, head)
                put(boot_entry + 4, head)
                put(boot_entry + 24, driver_base - 0x200000)
                put(boot_entry + 32, 0x1000)
                target_head = boot_head
        put(target_head, loader)
        put(target_head + 4, loader)
        put(loader, target_head)
        put(loader + 4, target_head)
        put(loader + 24, driver_base)
        put(loader + 32, item['module']['image_size'] + 4095 & ~4095)
        put(loader + 64, item['module']['checksum'])
        name = item['module_name'].upper().encode('utf-16le')
        put(loader + 44, len(name))
        put(loader + 48, buf)
        u.mem_write(buf, name)
    frame = struct.pack('<3I', ip, 8, flags) if driver else struct.pack('<5I', ip, 27, flags, values['esp'], 35)
    ksp = stack + 61440 - len(frame)
    u.mem_write(ksp, frame)
    u.reg_write(UC_X86_REG_ESP, ksp)
    u.reg_write(UC_X86_REG_EFLAGS, flags & ~768)
    try:
        u.emu_start(entry, ip + len(code), count=20000)
    except UcError as exc:
        raise AssertionError((item, seed, hex(u.reg_read(UC_X86_REG_EIP)), str(exc)))
    got = {n: u.reg_read(r) for n, r in regs.items()}
    assert got == expected, (item, seed, got, expected)
    assert u.reg_read(UC_X86_REG_EFLAGS) == wantedflags, (item, seed, 'flags', hex(u.reg_read(UC_X86_REG_EFLAGS)), hex(wantedflags))
    assert u.reg_read(UC_X86_REG_EIP) == ip + len(code) and u.reg_read(UC_X86_REG_CS) == (8 if driver else 27) and (u.reg_read(UC_X86_REG_FS) == (48 if driver else 59))
    if ea is not None:
        assert bytes(u.mem_read(ea, width)) == wantedmem, (item, seed, 'memory')
    rows.append(dict(module=item['module_name'], rva=hex(item['rva']), op=item['op'], seed=seed, loader_mode=loader_mode, passed=True))
