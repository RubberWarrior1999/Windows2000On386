mov ax,0x10
mov ds,ax
mov es,ax
mov ss,ax
mov esp,0x90000
mov [0x6014],edx
cld
mov dword ptr [0x6000],1295135810
mov dword ptr [0x6004],1
mov dword ptr [0x6008],17
mov dword ptr [0x600c],9
mov dword ptr [0x6010],4096
in al,0x61
and al,0xfd
or al,1
out 0x61,al
mov edi,0x6040
mov ebx,305419896
mov esi,9
outer:
call case0
add edi,16
call case1
add edi,16
call case2
add edi,16
call case3
add edi,16
call case4
add edi,16
call case5
add edi,16
call case6
add edi,16
call case7
add edi,16
call case8
add edi,16
call case9
add edi,16
call case10
add edi,16
call case11
add edi,16
call case12
add edi,16
call case13
add edi,16
call case14
add edi,16
call case15
add edi,16
call case16
add edi,16
dec esi
jnz outer
mov dword ptr [0x6004],0x454e4f44
stop:
cli
hlt
jmp stop
case0:
mov dword ptr [edi],0
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop0:
mov eax,305419896
mov eax,305419896
mov eax,305419896
mov eax,305419896
mov eax,305419896
mov eax,305419896
mov eax,305419896
mov eax,305419896
mov eax,305419896
mov eax,305419896
mov eax,305419896
mov eax,305419896
mov eax,305419896
mov eax,305419896
mov eax,305419896
mov eax,305419896
dec ecx
jnz loop0
mov [edi+12],eax
mov al,0x80
out 0x43,al
in al,0x42
mov dl,al
in al,0x42
mov dh,al
movzx eax,dx
neg ax
movzx eax,ax
mov [edi+8],eax
ret
case1:
mov dword ptr [edi],1
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop1:
mov eax,305419896
not eax;not eax
mov eax,305419896
not eax;not eax
mov eax,305419896
not eax;not eax
mov eax,305419896
not eax;not eax
mov eax,305419896
not eax;not eax
mov eax,305419896
not eax;not eax
mov eax,305419896
not eax;not eax
mov eax,305419896
not eax;not eax
mov eax,305419896
not eax;not eax
mov eax,305419896
not eax;not eax
mov eax,305419896
not eax;not eax
mov eax,305419896
not eax;not eax
mov eax,305419896
not eax;not eax
mov eax,305419896
not eax;not eax
mov eax,305419896
not eax;not eax
mov eax,305419896
not eax;not eax
dec ecx
jnz loop1
mov [edi+12],eax
mov al,0x80
out 0x43,al
in al,0x42
mov dl,al
in al,0x42
mov dh,al
movzx eax,dx
neg ax
movzx eax,ax
mov [edi+8],eax
ret
case2:
mov dword ptr [edi],2
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop2:
mov eax,305419896
mov eax,305419896
mov eax,305419896
mov eax,305419896
mov eax,305419896
mov eax,305419896
mov eax,305419896
mov eax,305419896
mov eax,305419896
mov eax,305419896
mov eax,305419896
mov eax,305419896
mov eax,305419896
mov eax,305419896
mov eax,305419896
mov eax,305419896
dec ecx
jnz loop2
mov [edi+12],eax
mov al,0x80
out 0x43,al
in al,0x42
mov dl,al
in al,0x42
mov dh,al
movzx eax,dx
neg ax
movzx eax,ax
mov [edi+8],eax
ret
case3:
mov dword ptr [edi],3
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop3:
mov eax,305419896
and eax,0xffff;and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xffff;and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xffff;and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xffff;and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xffff;and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xffff;and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xffff;and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xffff;and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xffff;and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xffff;and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xffff;and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xffff;and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xffff;and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xffff;and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xffff;and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xffff;and eax,0xff;cmp edx,edx
dec ecx
jnz loop3
mov [edi+12],eax
mov al,0x80
out 0x43,al
in al,0x42
mov dl,al
in al,0x42
mov dh,al
movzx eax,dx
neg ax
movzx eax,ax
mov [edi+8],eax
ret
case4:
mov dword ptr [edi],4
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop4:
mov eax,305419896
and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xff;cmp edx,edx
mov eax,305419896
and eax,0xff;cmp edx,edx
dec ecx
jnz loop4
mov [edi+12],eax
mov al,0x80
out 0x43,al
in al,0x42
mov dl,al
in al,0x42
mov dh,al
movzx eax,dx
neg ax
movzx eax,ax
mov [edi+8],eax
ret
case5:
mov dword ptr [edi],5
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop5:
mov eax,305419896
not eax;and eax,0xffffff00;not eax;cmp edx,edx
mov eax,305419896
not eax;and eax,0xffffff00;not eax;cmp edx,edx
mov eax,305419896
not eax;and eax,0xffffff00;not eax;cmp edx,edx
mov eax,305419896
not eax;and eax,0xffffff00;not eax;cmp edx,edx
mov eax,305419896
not eax;and eax,0xffffff00;not eax;cmp edx,edx
mov eax,305419896
not eax;and eax,0xffffff00;not eax;cmp edx,edx
mov eax,305419896
not eax;and eax,0xffffff00;not eax;cmp edx,edx
mov eax,305419896
not eax;and eax,0xffffff00;not eax;cmp edx,edx
mov eax,305419896
not eax;and eax,0xffffff00;not eax;cmp edx,edx
mov eax,305419896
not eax;and eax,0xffffff00;not eax;cmp edx,edx
mov eax,305419896
not eax;and eax,0xffffff00;not eax;cmp edx,edx
mov eax,305419896
not eax;and eax,0xffffff00;not eax;cmp edx,edx
mov eax,305419896
not eax;and eax,0xffffff00;not eax;cmp edx,edx
mov eax,305419896
not eax;and eax,0xffffff00;not eax;cmp edx,edx
mov eax,305419896
not eax;and eax,0xffffff00;not eax;cmp edx,edx
mov eax,305419896
not eax;and eax,0xffffff00;not eax;cmp edx,edx
dec ecx
jnz loop5
mov [edi+12],eax
mov al,0x80
out 0x43,al
in al,0x42
mov dl,al
in al,0x42
mov dh,al
movzx eax,dx
neg ax
movzx eax,ax
mov [edi+8],eax
ret
case6:
mov dword ptr [edi],6
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop6:
mov eax,305419896
or eax,0xff;cmp edx,edx
mov eax,305419896
or eax,0xff;cmp edx,edx
mov eax,305419896
or eax,0xff;cmp edx,edx
mov eax,305419896
or eax,0xff;cmp edx,edx
mov eax,305419896
or eax,0xff;cmp edx,edx
mov eax,305419896
or eax,0xff;cmp edx,edx
mov eax,305419896
or eax,0xff;cmp edx,edx
mov eax,305419896
or eax,0xff;cmp edx,edx
mov eax,305419896
or eax,0xff;cmp edx,edx
mov eax,305419896
or eax,0xff;cmp edx,edx
mov eax,305419896
or eax,0xff;cmp edx,edx
mov eax,305419896
or eax,0xff;cmp edx,edx
mov eax,305419896
or eax,0xff;cmp edx,edx
mov eax,305419896
or eax,0xff;cmp edx,edx
mov eax,305419896
or eax,0xff;cmp edx,edx
mov eax,305419896
or eax,0xff;cmp edx,edx
dec ecx
jnz loop6
mov [edi+12],eax
mov al,0x80
out 0x43,al
in al,0x42
mov dl,al
in al,0x42
mov dh,al
movzx eax,dx
neg ax
movzx eax,ax
mov [edi+8],eax
ret
case7:
mov dword ptr [edi],7
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop7:
mov eax,305419896
xor eax,0x100;xor eax,0x100;cmp edx,edx
mov eax,305419896
xor eax,0x100;xor eax,0x100;cmp edx,edx
mov eax,305419896
xor eax,0x100;xor eax,0x100;cmp edx,edx
mov eax,305419896
xor eax,0x100;xor eax,0x100;cmp edx,edx
mov eax,305419896
xor eax,0x100;xor eax,0x100;cmp edx,edx
mov eax,305419896
xor eax,0x100;xor eax,0x100;cmp edx,edx
mov eax,305419896
xor eax,0x100;xor eax,0x100;cmp edx,edx
mov eax,305419896
xor eax,0x100;xor eax,0x100;cmp edx,edx
mov eax,305419896
xor eax,0x100;xor eax,0x100;cmp edx,edx
mov eax,305419896
xor eax,0x100;xor eax,0x100;cmp edx,edx
mov eax,305419896
xor eax,0x100;xor eax,0x100;cmp edx,edx
mov eax,305419896
xor eax,0x100;xor eax,0x100;cmp edx,edx
mov eax,305419896
xor eax,0x100;xor eax,0x100;cmp edx,edx
mov eax,305419896
xor eax,0x100;xor eax,0x100;cmp edx,edx
mov eax,305419896
xor eax,0x100;xor eax,0x100;cmp edx,edx
mov eax,305419896
xor eax,0x100;xor eax,0x100;cmp edx,edx
dec ecx
jnz loop7
mov [edi+12],eax
mov al,0x80
out 0x43,al
in al,0x42
mov dl,al
in al,0x42
mov dh,al
movzx eax,dx
neg ax
movzx eax,ax
mov [edi+8],eax
ret
case8:
mov dword ptr [edi],8
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop8:
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
dec ecx
jnz loop8
mov [edi+12],eax
mov al,0x80
out 0x43,al
in al,0x42
mov dl,al
in al,0x42
mov dh,al
movzx eax,dx
neg ax
movzx eax,ax
mov [edi+8],eax
ret
case9:
mov dword ptr [edi],9
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop9:
mov eax,305419896
and ah,0xf;and ah,3;cmp edx,edx
mov eax,305419896
and ah,0xf;and ah,3;cmp edx,edx
mov eax,305419896
and ah,0xf;and ah,3;cmp edx,edx
mov eax,305419896
and ah,0xf;and ah,3;cmp edx,edx
mov eax,305419896
and ah,0xf;and ah,3;cmp edx,edx
mov eax,305419896
and ah,0xf;and ah,3;cmp edx,edx
mov eax,305419896
and ah,0xf;and ah,3;cmp edx,edx
mov eax,305419896
and ah,0xf;and ah,3;cmp edx,edx
mov eax,305419896
and ah,0xf;and ah,3;cmp edx,edx
mov eax,305419896
and ah,0xf;and ah,3;cmp edx,edx
mov eax,305419896
and ah,0xf;and ah,3;cmp edx,edx
mov eax,305419896
and ah,0xf;and ah,3;cmp edx,edx
mov eax,305419896
and ah,0xf;and ah,3;cmp edx,edx
mov eax,305419896
and ah,0xf;and ah,3;cmp edx,edx
mov eax,305419896
and ah,0xf;and ah,3;cmp edx,edx
mov eax,305419896
and ah,0xf;and ah,3;cmp edx,edx
dec ecx
jnz loop9
mov [edi+12],eax
mov al,0x80
out 0x43,al
in al,0x42
mov dl,al
in al,0x42
mov dh,al
movzx eax,dx
neg ax
movzx eax,ax
mov [edi+8],eax
ret
case10:
mov dword ptr [edi],10
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop10:
mov eax,305419896
and ah,3;cmp edx,edx
mov eax,305419896
and ah,3;cmp edx,edx
mov eax,305419896
and ah,3;cmp edx,edx
mov eax,305419896
and ah,3;cmp edx,edx
mov eax,305419896
and ah,3;cmp edx,edx
mov eax,305419896
and ah,3;cmp edx,edx
mov eax,305419896
and ah,3;cmp edx,edx
mov eax,305419896
and ah,3;cmp edx,edx
mov eax,305419896
and ah,3;cmp edx,edx
mov eax,305419896
and ah,3;cmp edx,edx
mov eax,305419896
and ah,3;cmp edx,edx
mov eax,305419896
and ah,3;cmp edx,edx
mov eax,305419896
and ah,3;cmp edx,edx
mov eax,305419896
and ah,3;cmp edx,edx
mov eax,305419896
and ah,3;cmp edx,edx
mov eax,305419896
and ah,3;cmp edx,edx
dec ecx
jnz loop10
mov [edi+12],eax
mov al,0x80
out 0x43,al
in al,0x42
mov dl,al
in al,0x42
mov dh,al
movzx eax,dx
neg ax
movzx eax,ax
mov [edi+8],eax
ret
case11:
mov dword ptr [edi],11
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop11:
mov eax,305419896
bts eax,3;bts eax,3;cmp edx,edx
mov eax,305419896
bts eax,3;bts eax,3;cmp edx,edx
mov eax,305419896
bts eax,3;bts eax,3;cmp edx,edx
mov eax,305419896
bts eax,3;bts eax,3;cmp edx,edx
mov eax,305419896
bts eax,3;bts eax,3;cmp edx,edx
mov eax,305419896
bts eax,3;bts eax,3;cmp edx,edx
mov eax,305419896
bts eax,3;bts eax,3;cmp edx,edx
mov eax,305419896
bts eax,3;bts eax,3;cmp edx,edx
mov eax,305419896
bts eax,3;bts eax,3;cmp edx,edx
mov eax,305419896
bts eax,3;bts eax,3;cmp edx,edx
mov eax,305419896
bts eax,3;bts eax,3;cmp edx,edx
mov eax,305419896
bts eax,3;bts eax,3;cmp edx,edx
mov eax,305419896
bts eax,3;bts eax,3;cmp edx,edx
mov eax,305419896
bts eax,3;bts eax,3;cmp edx,edx
mov eax,305419896
bts eax,3;bts eax,3;cmp edx,edx
mov eax,305419896
bts eax,3;bts eax,3;cmp edx,edx
dec ecx
jnz loop11
mov [edi+12],eax
mov al,0x80
out 0x43,al
in al,0x42
mov dl,al
in al,0x42
mov dh,al
movzx eax,dx
neg ax
movzx eax,ax
mov [edi+8],eax
ret
case12:
mov dword ptr [edi],12
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop12:
mov eax,305419896
or eax,8;cmp edx,edx
mov eax,305419896
or eax,8;cmp edx,edx
mov eax,305419896
or eax,8;cmp edx,edx
mov eax,305419896
or eax,8;cmp edx,edx
mov eax,305419896
or eax,8;cmp edx,edx
mov eax,305419896
or eax,8;cmp edx,edx
mov eax,305419896
or eax,8;cmp edx,edx
mov eax,305419896
or eax,8;cmp edx,edx
mov eax,305419896
or eax,8;cmp edx,edx
mov eax,305419896
or eax,8;cmp edx,edx
mov eax,305419896
or eax,8;cmp edx,edx
mov eax,305419896
or eax,8;cmp edx,edx
mov eax,305419896
or eax,8;cmp edx,edx
mov eax,305419896
or eax,8;cmp edx,edx
mov eax,305419896
or eax,8;cmp edx,edx
mov eax,305419896
or eax,8;cmp edx,edx
dec ecx
jnz loop12
mov [edi+12],eax
mov al,0x80
out 0x43,al
in al,0x42
mov dl,al
in al,0x42
mov dh,al
movzx eax,dx
neg ax
movzx eax,ax
mov [edi+8],eax
ret
case13:
mov dword ptr [edi],13
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop13:
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;and eax,0x00ffffff;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;and eax,0x00ffffff;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;and eax,0x00ffffff;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;and eax,0x00ffffff;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;and eax,0x00ffffff;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;and eax,0x00ffffff;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;and eax,0x00ffffff;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;and eax,0x00ffffff;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;and eax,0x00ffffff;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;and eax,0x00ffffff;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;and eax,0x00ffffff;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;and eax,0x00ffffff;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;and eax,0x00ffffff;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;and eax,0x00ffffff;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;and eax,0x00ffffff;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;and eax,0x00ffffff;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
dec ecx
jnz loop13
mov [edi+12],eax
mov al,0x80
out 0x43,al
in al,0x42
mov dl,al
in al,0x42
mov dh,al
movzx eax,dx
neg ax
movzx eax,ax
mov [edi+8],eax
ret
case14:
mov dword ptr [edi],14
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop14:
mov eax,305419896
and eax,0xffffff00;cmp edx,edx
mov eax,305419896
and eax,0xffffff00;cmp edx,edx
mov eax,305419896
and eax,0xffffff00;cmp edx,edx
mov eax,305419896
and eax,0xffffff00;cmp edx,edx
mov eax,305419896
and eax,0xffffff00;cmp edx,edx
mov eax,305419896
and eax,0xffffff00;cmp edx,edx
mov eax,305419896
and eax,0xffffff00;cmp edx,edx
mov eax,305419896
and eax,0xffffff00;cmp edx,edx
mov eax,305419896
and eax,0xffffff00;cmp edx,edx
mov eax,305419896
and eax,0xffffff00;cmp edx,edx
mov eax,305419896
and eax,0xffffff00;cmp edx,edx
mov eax,305419896
and eax,0xffffff00;cmp edx,edx
mov eax,305419896
and eax,0xffffff00;cmp edx,edx
mov eax,305419896
and eax,0xffffff00;cmp edx,edx
mov eax,305419896
and eax,0xffffff00;cmp edx,edx
mov eax,305419896
and eax,0xffffff00;cmp edx,edx
dec ecx
jnz loop14
mov [edi+12],eax
mov al,0x80
out 0x43,al
in al,0x42
mov dl,al
in al,0x42
mov dh,al
movzx eax,dx
neg ax
movzx eax,ax
mov [edi+8],eax
ret
case15:
mov dword ptr [edi],15
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop15:
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
mov eax,305419896
xchg al,ah;rol eax,16;xchg al,ah;xchg al,ah;rol eax,16;xchg al,ah;cmp edx,edx
dec ecx
jnz loop15
mov [edi+12],eax
mov al,0x80
out 0x43,al
in al,0x42
mov dl,al
in al,0x42
mov dh,al
movzx eax,dx
neg ax
movzx eax,ax
mov [edi+8],eax
ret
case16:
mov dword ptr [edi],16
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop16:
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
mov eax,305419896
cmp edx,edx
dec ecx
jnz loop16
mov [edi+12],eax
mov al,0x80
out 0x43,al
in al,0x42
mov dl,al
in al,0x42
mov dh,al
movzx eax,dx
neg ax
movzx eax,ax
mov [edi+8],eax
ret
