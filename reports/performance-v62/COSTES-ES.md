# Catálogo PIT v62

86Box interpreter PIT, CPL0/IF0 fixed seeds, full register fragments; not Windows performance

| CPU | Secuencia | Bytes menos | Ciclos menos | Resolución 2 ticks |
|---|---|---:|---:|---:|
| am386-dx40 | NTDLL-remove-NEG-bit0 | 3 | 3.9893 | 0.0670 |
| am386-dx40 | NTDLL-same-size-LEA-bit0 | 0 | 0.0335 | 0.0670 |
| am386-dx40 | NTDLL-remove-NEG-bit1 | 3 | 3.9893 | 0.0670 |
| am386-dx40 | NTDLL-same-size-LEA-bit1 | 0 | 0.0000 | 0.0670 |
| am386-dx40 | ACTIVE-KERNEL32-modular | 3 | 2.0114 | 0.0670 |
| am386-dx40 | ACTIVE-HAL-0x14226 | 4 | 1.9779 | 0.0670 |
| am386-dx40 | ACTIVE-HAL-0x143a6 | 2 | -0.0168 | 0.0670 |
| am386-dx40 | CLOCK_CONTROL | 0 | 0.0000 | 0.0670 |
| intel-dx2-66 | NTDLL-remove-NEG-bit0 | 3 | 3.0171 | 0.1117 |
| intel-dx2-66 | NTDLL-same-size-LEA-bit0 | 0 | 0.0000 | 0.1117 |
| intel-dx2-66 | NTDLL-remove-NEG-bit1 | 3 | 2.9892 | 0.1117 |
| intel-dx2-66 | NTDLL-same-size-LEA-bit1 | 0 | -0.0279 | 0.1117 |
| intel-dx2-66 | ACTIVE-KERNEL32-modular | 3 | 1.0057 | 0.1117 |
| intel-dx2-66 | ACTIVE-HAL-0x14226 | 4 | 2.0394 | 0.1117 |
| intel-dx2-66 | ACTIVE-HAL-0x143a6 | 2 | 2.0394 | 0.1117 |
| intel-dx2-66 | CLOCK_CONTROL | 0 | 0.0000 | 0.1117 |
| intel-dx4-100 | NTDLL-remove-NEG-bit0 | 3 | 2.9333 | 0.1676 |
| intel-dx4-100 | NTDLL-same-size-LEA-bit0 | 0 | 0.0419 | 0.1676 |
| intel-dx4-100 | NTDLL-remove-NEG-bit1 | 3 | 3.0171 | 0.1676 |
| intel-dx4-100 | NTDLL-same-size-LEA-bit1 | 0 | 0.0000 | 0.1676 |
| intel-dx4-100 | ACTIVE-KERNEL32-modular | 3 | 1.0057 | 0.1676 |
| intel-dx4-100 | ACTIVE-HAL-0x14226 | 4 | 2.0114 | 0.1676 |
| intel-dx4-100 | ACTIVE-HAL-0x143a6 | 2 | 2.0114 | 0.1676 |
| intel-dx4-100 | CLOCK_CONTROL | 0 | 0.0000 | 0.1676 |
| amd-am5x86-133 | NTDLL-remove-NEG-bit0 | 3 | 2.9613 | 0.2235 |
| amd-am5x86-133 | NTDLL-same-size-LEA-bit0 | 0 | 0.0000 | 0.2235 |
| amd-am5x86-133 | NTDLL-remove-NEG-bit1 | 3 | 3.0171 | 0.2235 |
| amd-am5x86-133 | NTDLL-same-size-LEA-bit1 | 0 | 0.0000 | 0.2235 |
| amd-am5x86-133 | ACTIVE-KERNEL32-modular | 3 | 0.9498 | 0.2235 |
| amd-am5x86-133 | ACTIVE-HAL-0x14226 | 4 | 1.9556 | 0.2235 |
| amd-am5x86-133 | ACTIVE-HAL-0x143a6 | 2 | 2.0114 | 0.2235 |
| amd-am5x86-133 | CLOCK_CONTROL | 0 | -0.0559 | 0.2235 |
| amd-am5x86-160 | NTDLL-remove-NEG-bit0 | 3 | 3.0171 | 0.2682 |
| amd-am5x86-160 | NTDLL-same-size-LEA-bit0 | 0 | 0.0000 | 0.2682 |
| amd-am5x86-160 | NTDLL-remove-NEG-bit1 | 3 | 2.9501 | 0.2682 |
| amd-am5x86-160 | NTDLL-same-size-LEA-bit1 | 0 | 0.0000 | 0.2682 |
| amd-am5x86-160 | ACTIVE-KERNEL32-modular | 3 | 1.0728 | 0.2682 |
| amd-am5x86-160 | ACTIVE-HAL-0x14226 | 4 | 2.0114 | 0.2682 |
| amd-am5x86-160 | ACTIVE-HAL-0x143a6 | 2 | 2.0114 | 0.2682 |
| amd-am5x86-160 | CLOCK_CONTROL | 0 | 0.0000 | 0.2682 |

LEA del mismo tamaño no acredita una mejora; se conserva el original en ese contrato. Los frentes de endpoint no autorizan compactación ni integración.
