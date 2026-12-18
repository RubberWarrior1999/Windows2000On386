L_40dc:
mov edx, dword ptr [esp+4]
L_40e1:
xor eax, eax
L_40e3:
test dl, 1
L_40e6:
je L_40ed
L_40e8:
push 0x10
pop eax
L_40ed:
test dl, 4
L_40f0:
je L_40f5
L_40f2:
or al, 0x8
L_40f5:
test dl, 8
L_40f8:
je L_40fd
L_40fa:
or al, 0x4
L_40fd:
test dl, 0x10
L_4100:
je L_4105
L_4102:
or al, 0x2
L_4105:
test dl, 0x20
L_4108:
je L_410d
L_410a:
or al, 0x1
L_410d:
test dl, 2
L_4110:
je L_4117
L_4112:
or eax, 0x80000
L_4117:
movzx ecx, dx
L_411a:
and ecx, 0xc00
L_4120:
cmp ch, 4
L_4123:
je L_8496
L_4129:
cmp ch, 8
L_412c:
je L_84a0
L_4132:
cmp ch, 0xc
L_4135:
je L_84aa
L_413b:
movzx ecx, dx
L_413e:
and ecx, 0x300
L_4144:
je L_84b4
L_414a:
cmp ecx, 0x200
L_4150:
jne L_4157
L_4152:
or eax, 0x10000
L_4157:
test dh, 0x10
L_415a:
jne L_84be
L_4160:
ret 
L_8496:
or ah, 0x1
L_849b:
jmp L_413b
L_84a0:
or ah, 0x2
L_84a5:
jmp L_413b
L_84aa:
or ah, 0x3
L_84af:
jmp L_413b
L_84b4:
or eax, 0x20000
L_84b9:
jmp L_4157
L_84be:
or eax, 0x40000
L_84c3:
jmp L_4160