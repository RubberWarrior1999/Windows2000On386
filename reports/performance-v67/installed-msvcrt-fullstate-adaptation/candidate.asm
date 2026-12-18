mov edx, dword ptr [esp+4]
mov eax, edx
and eax, 1
shl eax, 4
b2:
test dl, 4
jz b3
or al, 8
b3:
test dl, 8
jz b4
or al, 4
b4:
test dl, 0x10
jz b5
or al, 2
b5:
test dl, 0x20
jz denormal
inc eax
denormal:
test dl, 2
jz rounding
or eax, 0x80000
rounding:
mov ecx, edx
and ecx, 0xc00
shr ecx, 2
or eax, ecx
mov ecx, edx
and ecx, 0x300
jnz nonzero_pc
or eax, 0x20000
jmp infinity
nonzero_pc:
cmp ch, 2
jne infinity
or eax, 0x10000
infinity:
test dh, 0x10
jnz affine
and edx, 0xc00
test al, 0
ret
affine:
and edx, 0xc00
or eax, 0x40000
ret