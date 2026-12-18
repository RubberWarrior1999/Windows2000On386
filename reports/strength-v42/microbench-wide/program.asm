mov ax,0x10
mov ds,ax
mov es,ax
mov ss,ax
mov esp,0x90000
cld
mov dword ptr [0x6000],1295135810
mov dword ptr [0x6004],1
mov dword ptr [0x6008],53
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
call case17
add edi,16
call case18
add edi,16
call case19
add edi,16
call case20
add edi,16
call case21
add edi,16
call case22
add edi,16
call case23
add edi,16
call case24
add edi,16
call case25
add edi,16
call case26
add edi,16
call case27
add edi,16
call case28
add edi,16
call case29
add edi,16
call case30
add edi,16
call case31
add edi,16
call case32
add edi,16
call case33
add edi,16
call case34
add edi,16
call case35
add edi,16
call case36
add edi,16
call case37
add edi,16
call case38
add edi,16
call case39
add edi,16
call case40
add edi,16
call case41
add edi,16
call case42
add edi,16
call case43
add edi,16
call case44
add edi,16
call case45
add edi,16
call case46
add edi,16
call case47
add edi,16
call case48
add edi,16
call case49
add edi,16
call case50
add edi,16
call case51
add edi,16
call case52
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
shl eax,1
mov eax,305419896
shl eax,1
mov eax,305419896
shl eax,1
mov eax,305419896
shl eax,1
mov eax,305419896
shl eax,1
mov eax,305419896
shl eax,1
mov eax,305419896
shl eax,1
mov eax,305419896
shl eax,1
mov eax,305419896
shl eax,1
mov eax,305419896
shl eax,1
mov eax,305419896
shl eax,1
mov eax,305419896
shl eax,1
mov eax,305419896
shl eax,1
mov eax,305419896
shl eax,1
mov eax,305419896
shl eax,1
mov eax,305419896
shl eax,1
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
add eax,eax
mov eax,305419896
add eax,eax
mov eax,305419896
add eax,eax
mov eax,305419896
add eax,eax
mov eax,305419896
add eax,eax
mov eax,305419896
add eax,eax
mov eax,305419896
add eax,eax
mov eax,305419896
add eax,eax
mov eax,305419896
add eax,eax
mov eax,305419896
add eax,eax
mov eax,305419896
add eax,eax
mov eax,305419896
add eax,eax
mov eax,305419896
add eax,eax
mov eax,305419896
add eax,eax
mov eax,305419896
add eax,eax
mov eax,305419896
add eax,eax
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
imul eax,eax,2
mov eax,305419896
imul eax,eax,2
mov eax,305419896
imul eax,eax,2
mov eax,305419896
imul eax,eax,2
mov eax,305419896
imul eax,eax,2
mov eax,305419896
imul eax,eax,2
mov eax,305419896
imul eax,eax,2
mov eax,305419896
imul eax,eax,2
mov eax,305419896
imul eax,eax,2
mov eax,305419896
imul eax,eax,2
mov eax,305419896
imul eax,eax,2
mov eax,305419896
imul eax,eax,2
mov eax,305419896
imul eax,eax,2
mov eax,305419896
imul eax,eax,2
mov eax,305419896
imul eax,eax,2
mov eax,305419896
imul eax,eax,2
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
lea eax,[eax+eax]
mov eax,305419896
lea eax,[eax+eax]
mov eax,305419896
lea eax,[eax+eax]
mov eax,305419896
lea eax,[eax+eax]
mov eax,305419896
lea eax,[eax+eax]
mov eax,305419896
lea eax,[eax+eax]
mov eax,305419896
lea eax,[eax+eax]
mov eax,305419896
lea eax,[eax+eax]
mov eax,305419896
lea eax,[eax+eax]
mov eax,305419896
lea eax,[eax+eax]
mov eax,305419896
lea eax,[eax+eax]
mov eax,305419896
lea eax,[eax+eax]
mov eax,305419896
lea eax,[eax+eax]
mov eax,305419896
lea eax,[eax+eax]
mov eax,305419896
lea eax,[eax+eax]
mov eax,305419896
lea eax,[eax+eax]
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
imul eax,eax,3
mov eax,305419896
imul eax,eax,3
mov eax,305419896
imul eax,eax,3
mov eax,305419896
imul eax,eax,3
mov eax,305419896
imul eax,eax,3
mov eax,305419896
imul eax,eax,3
mov eax,305419896
imul eax,eax,3
mov eax,305419896
imul eax,eax,3
mov eax,305419896
imul eax,eax,3
mov eax,305419896
imul eax,eax,3
mov eax,305419896
imul eax,eax,3
mov eax,305419896
imul eax,eax,3
mov eax,305419896
imul eax,eax,3
mov eax,305419896
imul eax,eax,3
mov eax,305419896
imul eax,eax,3
mov eax,305419896
imul eax,eax,3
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
lea eax,[eax+eax*2]
mov eax,305419896
lea eax,[eax+eax*2]
mov eax,305419896
lea eax,[eax+eax*2]
mov eax,305419896
lea eax,[eax+eax*2]
mov eax,305419896
lea eax,[eax+eax*2]
mov eax,305419896
lea eax,[eax+eax*2]
mov eax,305419896
lea eax,[eax+eax*2]
mov eax,305419896
lea eax,[eax+eax*2]
mov eax,305419896
lea eax,[eax+eax*2]
mov eax,305419896
lea eax,[eax+eax*2]
mov eax,305419896
lea eax,[eax+eax*2]
mov eax,305419896
lea eax,[eax+eax*2]
mov eax,305419896
lea eax,[eax+eax*2]
mov eax,305419896
lea eax,[eax+eax*2]
mov eax,305419896
lea eax,[eax+eax*2]
mov eax,305419896
lea eax,[eax+eax*2]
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
imul eax,eax,4
mov eax,305419896
imul eax,eax,4
mov eax,305419896
imul eax,eax,4
mov eax,305419896
imul eax,eax,4
mov eax,305419896
imul eax,eax,4
mov eax,305419896
imul eax,eax,4
mov eax,305419896
imul eax,eax,4
mov eax,305419896
imul eax,eax,4
mov eax,305419896
imul eax,eax,4
mov eax,305419896
imul eax,eax,4
mov eax,305419896
imul eax,eax,4
mov eax,305419896
imul eax,eax,4
mov eax,305419896
imul eax,eax,4
mov eax,305419896
imul eax,eax,4
mov eax,305419896
imul eax,eax,4
mov eax,305419896
imul eax,eax,4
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
shl eax,2
mov eax,305419896
shl eax,2
mov eax,305419896
shl eax,2
mov eax,305419896
shl eax,2
mov eax,305419896
shl eax,2
mov eax,305419896
shl eax,2
mov eax,305419896
shl eax,2
mov eax,305419896
shl eax,2
mov eax,305419896
shl eax,2
mov eax,305419896
shl eax,2
mov eax,305419896
shl eax,2
mov eax,305419896
shl eax,2
mov eax,305419896
shl eax,2
mov eax,305419896
shl eax,2
mov eax,305419896
shl eax,2
mov eax,305419896
shl eax,2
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
imul eax,eax,5
mov eax,305419896
imul eax,eax,5
mov eax,305419896
imul eax,eax,5
mov eax,305419896
imul eax,eax,5
mov eax,305419896
imul eax,eax,5
mov eax,305419896
imul eax,eax,5
mov eax,305419896
imul eax,eax,5
mov eax,305419896
imul eax,eax,5
mov eax,305419896
imul eax,eax,5
mov eax,305419896
imul eax,eax,5
mov eax,305419896
imul eax,eax,5
mov eax,305419896
imul eax,eax,5
mov eax,305419896
imul eax,eax,5
mov eax,305419896
imul eax,eax,5
mov eax,305419896
imul eax,eax,5
mov eax,305419896
imul eax,eax,5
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
lea eax,[eax+eax*4]
mov eax,305419896
lea eax,[eax+eax*4]
mov eax,305419896
lea eax,[eax+eax*4]
mov eax,305419896
lea eax,[eax+eax*4]
mov eax,305419896
lea eax,[eax+eax*4]
mov eax,305419896
lea eax,[eax+eax*4]
mov eax,305419896
lea eax,[eax+eax*4]
mov eax,305419896
lea eax,[eax+eax*4]
mov eax,305419896
lea eax,[eax+eax*4]
mov eax,305419896
lea eax,[eax+eax*4]
mov eax,305419896
lea eax,[eax+eax*4]
mov eax,305419896
lea eax,[eax+eax*4]
mov eax,305419896
lea eax,[eax+eax*4]
mov eax,305419896
lea eax,[eax+eax*4]
mov eax,305419896
lea eax,[eax+eax*4]
mov eax,305419896
lea eax,[eax+eax*4]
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
imul eax,eax,8
mov eax,305419896
imul eax,eax,8
mov eax,305419896
imul eax,eax,8
mov eax,305419896
imul eax,eax,8
mov eax,305419896
imul eax,eax,8
mov eax,305419896
imul eax,eax,8
mov eax,305419896
imul eax,eax,8
mov eax,305419896
imul eax,eax,8
mov eax,305419896
imul eax,eax,8
mov eax,305419896
imul eax,eax,8
mov eax,305419896
imul eax,eax,8
mov eax,305419896
imul eax,eax,8
mov eax,305419896
imul eax,eax,8
mov eax,305419896
imul eax,eax,8
mov eax,305419896
imul eax,eax,8
mov eax,305419896
imul eax,eax,8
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
shl eax,3
mov eax,305419896
shl eax,3
mov eax,305419896
shl eax,3
mov eax,305419896
shl eax,3
mov eax,305419896
shl eax,3
mov eax,305419896
shl eax,3
mov eax,305419896
shl eax,3
mov eax,305419896
shl eax,3
mov eax,305419896
shl eax,3
mov eax,305419896
shl eax,3
mov eax,305419896
shl eax,3
mov eax,305419896
shl eax,3
mov eax,305419896
shl eax,3
mov eax,305419896
shl eax,3
mov eax,305419896
shl eax,3
mov eax,305419896
shl eax,3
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
imul eax,eax,9
mov eax,305419896
imul eax,eax,9
mov eax,305419896
imul eax,eax,9
mov eax,305419896
imul eax,eax,9
mov eax,305419896
imul eax,eax,9
mov eax,305419896
imul eax,eax,9
mov eax,305419896
imul eax,eax,9
mov eax,305419896
imul eax,eax,9
mov eax,305419896
imul eax,eax,9
mov eax,305419896
imul eax,eax,9
mov eax,305419896
imul eax,eax,9
mov eax,305419896
imul eax,eax,9
mov eax,305419896
imul eax,eax,9
mov eax,305419896
imul eax,eax,9
mov eax,305419896
imul eax,eax,9
mov eax,305419896
imul eax,eax,9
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
lea eax,[eax+eax*8]
mov eax,305419896
lea eax,[eax+eax*8]
mov eax,305419896
lea eax,[eax+eax*8]
mov eax,305419896
lea eax,[eax+eax*8]
mov eax,305419896
lea eax,[eax+eax*8]
mov eax,305419896
lea eax,[eax+eax*8]
mov eax,305419896
lea eax,[eax+eax*8]
mov eax,305419896
lea eax,[eax+eax*8]
mov eax,305419896
lea eax,[eax+eax*8]
mov eax,305419896
lea eax,[eax+eax*8]
mov eax,305419896
lea eax,[eax+eax*8]
mov eax,305419896
lea eax,[eax+eax*8]
mov eax,305419896
lea eax,[eax+eax*8]
mov eax,305419896
lea eax,[eax+eax*8]
mov eax,305419896
lea eax,[eax+eax*8]
mov eax,305419896
lea eax,[eax+eax*8]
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
imul eax,ebx,0
mov eax,305419896
imul eax,ebx,0
mov eax,305419896
imul eax,ebx,0
mov eax,305419896
imul eax,ebx,0
mov eax,305419896
imul eax,ebx,0
mov eax,305419896
imul eax,ebx,0
mov eax,305419896
imul eax,ebx,0
mov eax,305419896
imul eax,ebx,0
mov eax,305419896
imul eax,ebx,0
mov eax,305419896
imul eax,ebx,0
mov eax,305419896
imul eax,ebx,0
mov eax,305419896
imul eax,ebx,0
mov eax,305419896
imul eax,ebx,0
mov eax,305419896
imul eax,ebx,0
mov eax,305419896
imul eax,ebx,0
mov eax,305419896
imul eax,ebx,0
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
sub eax,eax
mov eax,305419896
sub eax,eax
mov eax,305419896
sub eax,eax
mov eax,305419896
sub eax,eax
mov eax,305419896
sub eax,eax
mov eax,305419896
sub eax,eax
mov eax,305419896
sub eax,eax
mov eax,305419896
sub eax,eax
mov eax,305419896
sub eax,eax
mov eax,305419896
sub eax,eax
mov eax,305419896
sub eax,eax
mov eax,305419896
sub eax,eax
mov eax,305419896
sub eax,eax
mov eax,305419896
sub eax,eax
mov eax,305419896
sub eax,eax
mov eax,305419896
sub eax,eax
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
case17:
mov dword ptr [edi],17
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop17:
mov eax,305419896
imul eax,ebx,1
mov eax,305419896
imul eax,ebx,1
mov eax,305419896
imul eax,ebx,1
mov eax,305419896
imul eax,ebx,1
mov eax,305419896
imul eax,ebx,1
mov eax,305419896
imul eax,ebx,1
mov eax,305419896
imul eax,ebx,1
mov eax,305419896
imul eax,ebx,1
mov eax,305419896
imul eax,ebx,1
mov eax,305419896
imul eax,ebx,1
mov eax,305419896
imul eax,ebx,1
mov eax,305419896
imul eax,ebx,1
mov eax,305419896
imul eax,ebx,1
mov eax,305419896
imul eax,ebx,1
mov eax,305419896
imul eax,ebx,1
mov eax,305419896
imul eax,ebx,1
dec ecx
jnz loop17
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
case18:
mov dword ptr [edi],18
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop18:
mov eax,305419896
mov eax,ebx
mov eax,305419896
mov eax,ebx
mov eax,305419896
mov eax,ebx
mov eax,305419896
mov eax,ebx
mov eax,305419896
mov eax,ebx
mov eax,305419896
mov eax,ebx
mov eax,305419896
mov eax,ebx
mov eax,305419896
mov eax,ebx
mov eax,305419896
mov eax,ebx
mov eax,305419896
mov eax,ebx
mov eax,305419896
mov eax,ebx
mov eax,305419896
mov eax,ebx
mov eax,305419896
mov eax,ebx
mov eax,305419896
mov eax,ebx
mov eax,305419896
mov eax,ebx
mov eax,305419896
mov eax,ebx
dec ecx
jnz loop18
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
case19:
mov dword ptr [edi],19
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop19:
mov eax,305419896
imul eax,ebx,-1
mov eax,305419896
imul eax,ebx,-1
mov eax,305419896
imul eax,ebx,-1
mov eax,305419896
imul eax,ebx,-1
mov eax,305419896
imul eax,ebx,-1
mov eax,305419896
imul eax,ebx,-1
mov eax,305419896
imul eax,ebx,-1
mov eax,305419896
imul eax,ebx,-1
mov eax,305419896
imul eax,ebx,-1
mov eax,305419896
imul eax,ebx,-1
mov eax,305419896
imul eax,ebx,-1
mov eax,305419896
imul eax,ebx,-1
mov eax,305419896
imul eax,ebx,-1
mov eax,305419896
imul eax,ebx,-1
mov eax,305419896
imul eax,ebx,-1
mov eax,305419896
imul eax,ebx,-1
dec ecx
jnz loop19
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
case20:
mov dword ptr [edi],20
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop20:
mov eax,305419896
mov eax,ebx;neg eax
mov eax,305419896
mov eax,ebx;neg eax
mov eax,305419896
mov eax,ebx;neg eax
mov eax,305419896
mov eax,ebx;neg eax
mov eax,305419896
mov eax,ebx;neg eax
mov eax,305419896
mov eax,ebx;neg eax
mov eax,305419896
mov eax,ebx;neg eax
mov eax,305419896
mov eax,ebx;neg eax
mov eax,305419896
mov eax,ebx;neg eax
mov eax,305419896
mov eax,ebx;neg eax
mov eax,305419896
mov eax,ebx;neg eax
mov eax,305419896
mov eax,ebx;neg eax
mov eax,305419896
mov eax,ebx;neg eax
mov eax,305419896
mov eax,ebx;neg eax
mov eax,305419896
mov eax,ebx;neg eax
mov eax,305419896
mov eax,ebx;neg eax
dec ecx
jnz loop20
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
case21:
mov dword ptr [edi],21
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop21:
mov eax,305419896
imul eax,ebx,16
mov eax,305419896
imul eax,ebx,16
mov eax,305419896
imul eax,ebx,16
mov eax,305419896
imul eax,ebx,16
mov eax,305419896
imul eax,ebx,16
mov eax,305419896
imul eax,ebx,16
mov eax,305419896
imul eax,ebx,16
mov eax,305419896
imul eax,ebx,16
mov eax,305419896
imul eax,ebx,16
mov eax,305419896
imul eax,ebx,16
mov eax,305419896
imul eax,ebx,16
mov eax,305419896
imul eax,ebx,16
mov eax,305419896
imul eax,ebx,16
mov eax,305419896
imul eax,ebx,16
mov eax,305419896
imul eax,ebx,16
mov eax,305419896
imul eax,ebx,16
dec ecx
jnz loop21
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
case22:
mov dword ptr [edi],22
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop22:
mov eax,305419896
mov eax,ebx;shl eax,4
mov eax,305419896
mov eax,ebx;shl eax,4
mov eax,305419896
mov eax,ebx;shl eax,4
mov eax,305419896
mov eax,ebx;shl eax,4
mov eax,305419896
mov eax,ebx;shl eax,4
mov eax,305419896
mov eax,ebx;shl eax,4
mov eax,305419896
mov eax,ebx;shl eax,4
mov eax,305419896
mov eax,ebx;shl eax,4
mov eax,305419896
mov eax,ebx;shl eax,4
mov eax,305419896
mov eax,ebx;shl eax,4
mov eax,305419896
mov eax,ebx;shl eax,4
mov eax,305419896
mov eax,ebx;shl eax,4
mov eax,305419896
mov eax,ebx;shl eax,4
mov eax,305419896
mov eax,ebx;shl eax,4
mov eax,305419896
mov eax,ebx;shl eax,4
mov eax,305419896
mov eax,ebx;shl eax,4
dec ecx
jnz loop22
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
case23:
mov dword ptr [edi],23
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop23:
mov eax,305419896
imul eax,ebx,32
mov eax,305419896
imul eax,ebx,32
mov eax,305419896
imul eax,ebx,32
mov eax,305419896
imul eax,ebx,32
mov eax,305419896
imul eax,ebx,32
mov eax,305419896
imul eax,ebx,32
mov eax,305419896
imul eax,ebx,32
mov eax,305419896
imul eax,ebx,32
mov eax,305419896
imul eax,ebx,32
mov eax,305419896
imul eax,ebx,32
mov eax,305419896
imul eax,ebx,32
mov eax,305419896
imul eax,ebx,32
mov eax,305419896
imul eax,ebx,32
mov eax,305419896
imul eax,ebx,32
mov eax,305419896
imul eax,ebx,32
mov eax,305419896
imul eax,ebx,32
dec ecx
jnz loop23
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
case24:
mov dword ptr [edi],24
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop24:
mov eax,305419896
mov eax,ebx;shl eax,5
mov eax,305419896
mov eax,ebx;shl eax,5
mov eax,305419896
mov eax,ebx;shl eax,5
mov eax,305419896
mov eax,ebx;shl eax,5
mov eax,305419896
mov eax,ebx;shl eax,5
mov eax,305419896
mov eax,ebx;shl eax,5
mov eax,305419896
mov eax,ebx;shl eax,5
mov eax,305419896
mov eax,ebx;shl eax,5
mov eax,305419896
mov eax,ebx;shl eax,5
mov eax,305419896
mov eax,ebx;shl eax,5
mov eax,305419896
mov eax,ebx;shl eax,5
mov eax,305419896
mov eax,ebx;shl eax,5
mov eax,305419896
mov eax,ebx;shl eax,5
mov eax,305419896
mov eax,ebx;shl eax,5
mov eax,305419896
mov eax,ebx;shl eax,5
mov eax,305419896
mov eax,ebx;shl eax,5
dec ecx
jnz loop24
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
case25:
mov dword ptr [edi],25
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop25:
mov eax,305419896
imul eax,ebx,64
mov eax,305419896
imul eax,ebx,64
mov eax,305419896
imul eax,ebx,64
mov eax,305419896
imul eax,ebx,64
mov eax,305419896
imul eax,ebx,64
mov eax,305419896
imul eax,ebx,64
mov eax,305419896
imul eax,ebx,64
mov eax,305419896
imul eax,ebx,64
mov eax,305419896
imul eax,ebx,64
mov eax,305419896
imul eax,ebx,64
mov eax,305419896
imul eax,ebx,64
mov eax,305419896
imul eax,ebx,64
mov eax,305419896
imul eax,ebx,64
mov eax,305419896
imul eax,ebx,64
mov eax,305419896
imul eax,ebx,64
mov eax,305419896
imul eax,ebx,64
dec ecx
jnz loop25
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
case26:
mov dword ptr [edi],26
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop26:
mov eax,305419896
mov eax,ebx;shl eax,6
mov eax,305419896
mov eax,ebx;shl eax,6
mov eax,305419896
mov eax,ebx;shl eax,6
mov eax,305419896
mov eax,ebx;shl eax,6
mov eax,305419896
mov eax,ebx;shl eax,6
mov eax,305419896
mov eax,ebx;shl eax,6
mov eax,305419896
mov eax,ebx;shl eax,6
mov eax,305419896
mov eax,ebx;shl eax,6
mov eax,305419896
mov eax,ebx;shl eax,6
mov eax,305419896
mov eax,ebx;shl eax,6
mov eax,305419896
mov eax,ebx;shl eax,6
mov eax,305419896
mov eax,ebx;shl eax,6
mov eax,305419896
mov eax,ebx;shl eax,6
mov eax,305419896
mov eax,ebx;shl eax,6
mov eax,305419896
mov eax,ebx;shl eax,6
mov eax,305419896
mov eax,ebx;shl eax,6
dec ecx
jnz loop26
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
case27:
mov dword ptr [edi],27
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop27:
mov eax,305419896
imul eax,ebx,128
mov eax,305419896
imul eax,ebx,128
mov eax,305419896
imul eax,ebx,128
mov eax,305419896
imul eax,ebx,128
mov eax,305419896
imul eax,ebx,128
mov eax,305419896
imul eax,ebx,128
mov eax,305419896
imul eax,ebx,128
mov eax,305419896
imul eax,ebx,128
mov eax,305419896
imul eax,ebx,128
mov eax,305419896
imul eax,ebx,128
mov eax,305419896
imul eax,ebx,128
mov eax,305419896
imul eax,ebx,128
mov eax,305419896
imul eax,ebx,128
mov eax,305419896
imul eax,ebx,128
mov eax,305419896
imul eax,ebx,128
mov eax,305419896
imul eax,ebx,128
dec ecx
jnz loop27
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
case28:
mov dword ptr [edi],28
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop28:
mov eax,305419896
mov eax,ebx;shl eax,7
mov eax,305419896
mov eax,ebx;shl eax,7
mov eax,305419896
mov eax,ebx;shl eax,7
mov eax,305419896
mov eax,ebx;shl eax,7
mov eax,305419896
mov eax,ebx;shl eax,7
mov eax,305419896
mov eax,ebx;shl eax,7
mov eax,305419896
mov eax,ebx;shl eax,7
mov eax,305419896
mov eax,ebx;shl eax,7
mov eax,305419896
mov eax,ebx;shl eax,7
mov eax,305419896
mov eax,ebx;shl eax,7
mov eax,305419896
mov eax,ebx;shl eax,7
mov eax,305419896
mov eax,ebx;shl eax,7
mov eax,305419896
mov eax,ebx;shl eax,7
mov eax,305419896
mov eax,ebx;shl eax,7
mov eax,305419896
mov eax,ebx;shl eax,7
mov eax,305419896
mov eax,ebx;shl eax,7
dec ecx
jnz loop28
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
case29:
mov dword ptr [edi],29
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop29:
mov eax,305419896
imul eax,ebx,256
mov eax,305419896
imul eax,ebx,256
mov eax,305419896
imul eax,ebx,256
mov eax,305419896
imul eax,ebx,256
mov eax,305419896
imul eax,ebx,256
mov eax,305419896
imul eax,ebx,256
mov eax,305419896
imul eax,ebx,256
mov eax,305419896
imul eax,ebx,256
mov eax,305419896
imul eax,ebx,256
mov eax,305419896
imul eax,ebx,256
mov eax,305419896
imul eax,ebx,256
mov eax,305419896
imul eax,ebx,256
mov eax,305419896
imul eax,ebx,256
mov eax,305419896
imul eax,ebx,256
mov eax,305419896
imul eax,ebx,256
mov eax,305419896
imul eax,ebx,256
dec ecx
jnz loop29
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
case30:
mov dword ptr [edi],30
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop30:
mov eax,305419896
mov eax,ebx;shl eax,8
mov eax,305419896
mov eax,ebx;shl eax,8
mov eax,305419896
mov eax,ebx;shl eax,8
mov eax,305419896
mov eax,ebx;shl eax,8
mov eax,305419896
mov eax,ebx;shl eax,8
mov eax,305419896
mov eax,ebx;shl eax,8
mov eax,305419896
mov eax,ebx;shl eax,8
mov eax,305419896
mov eax,ebx;shl eax,8
mov eax,305419896
mov eax,ebx;shl eax,8
mov eax,305419896
mov eax,ebx;shl eax,8
mov eax,305419896
mov eax,ebx;shl eax,8
mov eax,305419896
mov eax,ebx;shl eax,8
mov eax,305419896
mov eax,ebx;shl eax,8
mov eax,305419896
mov eax,ebx;shl eax,8
mov eax,305419896
mov eax,ebx;shl eax,8
mov eax,305419896
mov eax,ebx;shl eax,8
dec ecx
jnz loop30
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
case31:
mov dword ptr [edi],31
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop31:
mov eax,305419896
imul eax,ebx,512
mov eax,305419896
imul eax,ebx,512
mov eax,305419896
imul eax,ebx,512
mov eax,305419896
imul eax,ebx,512
mov eax,305419896
imul eax,ebx,512
mov eax,305419896
imul eax,ebx,512
mov eax,305419896
imul eax,ebx,512
mov eax,305419896
imul eax,ebx,512
mov eax,305419896
imul eax,ebx,512
mov eax,305419896
imul eax,ebx,512
mov eax,305419896
imul eax,ebx,512
mov eax,305419896
imul eax,ebx,512
mov eax,305419896
imul eax,ebx,512
mov eax,305419896
imul eax,ebx,512
mov eax,305419896
imul eax,ebx,512
mov eax,305419896
imul eax,ebx,512
dec ecx
jnz loop31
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
case32:
mov dword ptr [edi],32
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop32:
mov eax,305419896
mov eax,ebx;shl eax,9
mov eax,305419896
mov eax,ebx;shl eax,9
mov eax,305419896
mov eax,ebx;shl eax,9
mov eax,305419896
mov eax,ebx;shl eax,9
mov eax,305419896
mov eax,ebx;shl eax,9
mov eax,305419896
mov eax,ebx;shl eax,9
mov eax,305419896
mov eax,ebx;shl eax,9
mov eax,305419896
mov eax,ebx;shl eax,9
mov eax,305419896
mov eax,ebx;shl eax,9
mov eax,305419896
mov eax,ebx;shl eax,9
mov eax,305419896
mov eax,ebx;shl eax,9
mov eax,305419896
mov eax,ebx;shl eax,9
mov eax,305419896
mov eax,ebx;shl eax,9
mov eax,305419896
mov eax,ebx;shl eax,9
mov eax,305419896
mov eax,ebx;shl eax,9
mov eax,305419896
mov eax,ebx;shl eax,9
dec ecx
jnz loop32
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
case33:
mov dword ptr [edi],33
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop33:
mov eax,305419896
imul eax,ebx,1024
mov eax,305419896
imul eax,ebx,1024
mov eax,305419896
imul eax,ebx,1024
mov eax,305419896
imul eax,ebx,1024
mov eax,305419896
imul eax,ebx,1024
mov eax,305419896
imul eax,ebx,1024
mov eax,305419896
imul eax,ebx,1024
mov eax,305419896
imul eax,ebx,1024
mov eax,305419896
imul eax,ebx,1024
mov eax,305419896
imul eax,ebx,1024
mov eax,305419896
imul eax,ebx,1024
mov eax,305419896
imul eax,ebx,1024
mov eax,305419896
imul eax,ebx,1024
mov eax,305419896
imul eax,ebx,1024
mov eax,305419896
imul eax,ebx,1024
mov eax,305419896
imul eax,ebx,1024
dec ecx
jnz loop33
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
case34:
mov dword ptr [edi],34
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop34:
mov eax,305419896
mov eax,ebx;shl eax,10
mov eax,305419896
mov eax,ebx;shl eax,10
mov eax,305419896
mov eax,ebx;shl eax,10
mov eax,305419896
mov eax,ebx;shl eax,10
mov eax,305419896
mov eax,ebx;shl eax,10
mov eax,305419896
mov eax,ebx;shl eax,10
mov eax,305419896
mov eax,ebx;shl eax,10
mov eax,305419896
mov eax,ebx;shl eax,10
mov eax,305419896
mov eax,ebx;shl eax,10
mov eax,305419896
mov eax,ebx;shl eax,10
mov eax,305419896
mov eax,ebx;shl eax,10
mov eax,305419896
mov eax,ebx;shl eax,10
mov eax,305419896
mov eax,ebx;shl eax,10
mov eax,305419896
mov eax,ebx;shl eax,10
mov eax,305419896
mov eax,ebx;shl eax,10
mov eax,305419896
mov eax,ebx;shl eax,10
dec ecx
jnz loop34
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
case35:
mov dword ptr [edi],35
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop35:
mov eax,305419896
imul eax,ebx,4096
mov eax,305419896
imul eax,ebx,4096
mov eax,305419896
imul eax,ebx,4096
mov eax,305419896
imul eax,ebx,4096
mov eax,305419896
imul eax,ebx,4096
mov eax,305419896
imul eax,ebx,4096
mov eax,305419896
imul eax,ebx,4096
mov eax,305419896
imul eax,ebx,4096
mov eax,305419896
imul eax,ebx,4096
mov eax,305419896
imul eax,ebx,4096
mov eax,305419896
imul eax,ebx,4096
mov eax,305419896
imul eax,ebx,4096
mov eax,305419896
imul eax,ebx,4096
mov eax,305419896
imul eax,ebx,4096
mov eax,305419896
imul eax,ebx,4096
mov eax,305419896
imul eax,ebx,4096
dec ecx
jnz loop35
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
case36:
mov dword ptr [edi],36
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop36:
mov eax,305419896
mov eax,ebx;shl eax,12
mov eax,305419896
mov eax,ebx;shl eax,12
mov eax,305419896
mov eax,ebx;shl eax,12
mov eax,305419896
mov eax,ebx;shl eax,12
mov eax,305419896
mov eax,ebx;shl eax,12
mov eax,305419896
mov eax,ebx;shl eax,12
mov eax,305419896
mov eax,ebx;shl eax,12
mov eax,305419896
mov eax,ebx;shl eax,12
mov eax,305419896
mov eax,ebx;shl eax,12
mov eax,305419896
mov eax,ebx;shl eax,12
mov eax,305419896
mov eax,ebx;shl eax,12
mov eax,305419896
mov eax,ebx;shl eax,12
mov eax,305419896
mov eax,ebx;shl eax,12
mov eax,305419896
mov eax,ebx;shl eax,12
mov eax,305419896
mov eax,ebx;shl eax,12
mov eax,305419896
mov eax,ebx;shl eax,12
dec ecx
jnz loop36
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
case37:
mov dword ptr [edi],37
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop37:
mov eax,305419896
imul eax,ebx,65536
mov eax,305419896
imul eax,ebx,65536
mov eax,305419896
imul eax,ebx,65536
mov eax,305419896
imul eax,ebx,65536
mov eax,305419896
imul eax,ebx,65536
mov eax,305419896
imul eax,ebx,65536
mov eax,305419896
imul eax,ebx,65536
mov eax,305419896
imul eax,ebx,65536
mov eax,305419896
imul eax,ebx,65536
mov eax,305419896
imul eax,ebx,65536
mov eax,305419896
imul eax,ebx,65536
mov eax,305419896
imul eax,ebx,65536
mov eax,305419896
imul eax,ebx,65536
mov eax,305419896
imul eax,ebx,65536
mov eax,305419896
imul eax,ebx,65536
mov eax,305419896
imul eax,ebx,65536
dec ecx
jnz loop37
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
case38:
mov dword ptr [edi],38
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop38:
mov eax,305419896
mov eax,ebx;shl eax,16
mov eax,305419896
mov eax,ebx;shl eax,16
mov eax,305419896
mov eax,ebx;shl eax,16
mov eax,305419896
mov eax,ebx;shl eax,16
mov eax,305419896
mov eax,ebx;shl eax,16
mov eax,305419896
mov eax,ebx;shl eax,16
mov eax,305419896
mov eax,ebx;shl eax,16
mov eax,305419896
mov eax,ebx;shl eax,16
mov eax,305419896
mov eax,ebx;shl eax,16
mov eax,305419896
mov eax,ebx;shl eax,16
mov eax,305419896
mov eax,ebx;shl eax,16
mov eax,305419896
mov eax,ebx;shl eax,16
mov eax,305419896
mov eax,ebx;shl eax,16
mov eax,305419896
mov eax,ebx;shl eax,16
mov eax,305419896
mov eax,ebx;shl eax,16
mov eax,305419896
mov eax,ebx;shl eax,16
dec ecx
jnz loop38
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
case39:
mov dword ptr [edi],39
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop39:
mov eax,305419896
imul eax,ebx,7
mov eax,305419896
imul eax,ebx,7
mov eax,305419896
imul eax,ebx,7
mov eax,305419896
imul eax,ebx,7
mov eax,305419896
imul eax,ebx,7
mov eax,305419896
imul eax,ebx,7
mov eax,305419896
imul eax,ebx,7
mov eax,305419896
imul eax,ebx,7
mov eax,305419896
imul eax,ebx,7
mov eax,305419896
imul eax,ebx,7
mov eax,305419896
imul eax,ebx,7
mov eax,305419896
imul eax,ebx,7
mov eax,305419896
imul eax,ebx,7
mov eax,305419896
imul eax,ebx,7
mov eax,305419896
imul eax,ebx,7
mov eax,305419896
imul eax,ebx,7
dec ecx
jnz loop39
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
case40:
mov dword ptr [edi],40
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop40:
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[eax+ebx*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[eax+ebx*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[eax+ebx*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[eax+ebx*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[eax+ebx*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[eax+ebx*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[eax+ebx*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[eax+ebx*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[eax+ebx*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[eax+ebx*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[eax+ebx*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[eax+ebx*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[eax+ebx*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[eax+ebx*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[eax+ebx*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[eax+ebx*4]
dec ecx
jnz loop40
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
case41:
mov dword ptr [edi],41
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop41:
mov eax,305419896
imul eax,ebx,13
mov eax,305419896
imul eax,ebx,13
mov eax,305419896
imul eax,ebx,13
mov eax,305419896
imul eax,ebx,13
mov eax,305419896
imul eax,ebx,13
mov eax,305419896
imul eax,ebx,13
mov eax,305419896
imul eax,ebx,13
mov eax,305419896
imul eax,ebx,13
mov eax,305419896
imul eax,ebx,13
mov eax,305419896
imul eax,ebx,13
mov eax,305419896
imul eax,ebx,13
mov eax,305419896
imul eax,ebx,13
mov eax,305419896
imul eax,ebx,13
mov eax,305419896
imul eax,ebx,13
mov eax,305419896
imul eax,ebx,13
mov eax,305419896
imul eax,ebx,13
dec ecx
jnz loop41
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
case42:
mov dword ptr [edi],42
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop42:
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*4]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*4]
dec ecx
jnz loop42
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
case43:
mov dword ptr [edi],43
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop43:
mov eax,305419896
imul eax,ebx,25
mov eax,305419896
imul eax,ebx,25
mov eax,305419896
imul eax,ebx,25
mov eax,305419896
imul eax,ebx,25
mov eax,305419896
imul eax,ebx,25
mov eax,305419896
imul eax,ebx,25
mov eax,305419896
imul eax,ebx,25
mov eax,305419896
imul eax,ebx,25
mov eax,305419896
imul eax,ebx,25
mov eax,305419896
imul eax,ebx,25
mov eax,305419896
imul eax,ebx,25
mov eax,305419896
imul eax,ebx,25
mov eax,305419896
imul eax,ebx,25
mov eax,305419896
imul eax,ebx,25
mov eax,305419896
imul eax,ebx,25
mov eax,305419896
imul eax,ebx,25
dec ecx
jnz loop43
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
case44:
mov dword ptr [edi],44
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop44:
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*8]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*8]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*8]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*8]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*8]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*8]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*8]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*8]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*8]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*8]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*8]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*8]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*8]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*8]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*8]
mov eax,305419896
lea eax,[ebx+ebx*2];lea eax,[ebx+eax*8]
dec ecx
jnz loop44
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
case45:
mov dword ptr [edi],45
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop45:
mov eax,305419896
imul eax,ebx,160
mov eax,305419896
imul eax,ebx,160
mov eax,305419896
imul eax,ebx,160
mov eax,305419896
imul eax,ebx,160
mov eax,305419896
imul eax,ebx,160
mov eax,305419896
imul eax,ebx,160
mov eax,305419896
imul eax,ebx,160
mov eax,305419896
imul eax,ebx,160
mov eax,305419896
imul eax,ebx,160
mov eax,305419896
imul eax,ebx,160
mov eax,305419896
imul eax,ebx,160
mov eax,305419896
imul eax,ebx,160
mov eax,305419896
imul eax,ebx,160
mov eax,305419896
imul eax,ebx,160
mov eax,305419896
imul eax,ebx,160
mov eax,305419896
imul eax,ebx,160
dec ecx
jnz loop45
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
case46:
mov dword ptr [edi],46
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop46:
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,5
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,5
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,5
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,5
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,5
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,5
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,5
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,5
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,5
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,5
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,5
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,5
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,5
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,5
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,5
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,5
dec ecx
jnz loop46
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
case47:
mov dword ptr [edi],47
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop47:
mov eax,305419896
imul eax,ebx,320
mov eax,305419896
imul eax,ebx,320
mov eax,305419896
imul eax,ebx,320
mov eax,305419896
imul eax,ebx,320
mov eax,305419896
imul eax,ebx,320
mov eax,305419896
imul eax,ebx,320
mov eax,305419896
imul eax,ebx,320
mov eax,305419896
imul eax,ebx,320
mov eax,305419896
imul eax,ebx,320
mov eax,305419896
imul eax,ebx,320
mov eax,305419896
imul eax,ebx,320
mov eax,305419896
imul eax,ebx,320
mov eax,305419896
imul eax,ebx,320
mov eax,305419896
imul eax,ebx,320
mov eax,305419896
imul eax,ebx,320
mov eax,305419896
imul eax,ebx,320
dec ecx
jnz loop47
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
case48:
mov dword ptr [edi],48
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop48:
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,6
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,6
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,6
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,6
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,6
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,6
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,6
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,6
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,6
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,6
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,6
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,6
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,6
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,6
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,6
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,6
dec ecx
jnz loop48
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
case49:
mov dword ptr [edi],49
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop49:
mov eax,305419896
imul eax,ebx,640
mov eax,305419896
imul eax,ebx,640
mov eax,305419896
imul eax,ebx,640
mov eax,305419896
imul eax,ebx,640
mov eax,305419896
imul eax,ebx,640
mov eax,305419896
imul eax,ebx,640
mov eax,305419896
imul eax,ebx,640
mov eax,305419896
imul eax,ebx,640
mov eax,305419896
imul eax,ebx,640
mov eax,305419896
imul eax,ebx,640
mov eax,305419896
imul eax,ebx,640
mov eax,305419896
imul eax,ebx,640
mov eax,305419896
imul eax,ebx,640
mov eax,305419896
imul eax,ebx,640
mov eax,305419896
imul eax,ebx,640
mov eax,305419896
imul eax,ebx,640
dec ecx
jnz loop49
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
case50:
mov dword ptr [edi],50
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop50:
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,7
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,7
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,7
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,7
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,7
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,7
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,7
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,7
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,7
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,7
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,7
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,7
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,7
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,7
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,7
mov eax,305419896
lea eax,[ebx+ebx*4];shl eax,7
dec ecx
jnz loop50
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
case51:
mov dword ptr [edi],51
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop51:
mov eax,305419896
imul eax,ebx,768
mov eax,305419896
imul eax,ebx,768
mov eax,305419896
imul eax,ebx,768
mov eax,305419896
imul eax,ebx,768
mov eax,305419896
imul eax,ebx,768
mov eax,305419896
imul eax,ebx,768
mov eax,305419896
imul eax,ebx,768
mov eax,305419896
imul eax,ebx,768
mov eax,305419896
imul eax,ebx,768
mov eax,305419896
imul eax,ebx,768
mov eax,305419896
imul eax,ebx,768
mov eax,305419896
imul eax,ebx,768
mov eax,305419896
imul eax,ebx,768
mov eax,305419896
imul eax,ebx,768
mov eax,305419896
imul eax,ebx,768
mov eax,305419896
imul eax,ebx,768
dec ecx
jnz loop51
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
case52:
mov dword ptr [edi],52
mov [edi+4],esi
mov al,0xb0
out 0x43,al
xor eax,eax
out 0x42,al
out 0x42,al
mov ecx,256
loop52:
mov eax,305419896
lea eax,[ebx+ebx*2];shl eax,8
mov eax,305419896
lea eax,[ebx+ebx*2];shl eax,8
mov eax,305419896
lea eax,[ebx+ebx*2];shl eax,8
mov eax,305419896
lea eax,[ebx+ebx*2];shl eax,8
mov eax,305419896
lea eax,[ebx+ebx*2];shl eax,8
mov eax,305419896
lea eax,[ebx+ebx*2];shl eax,8
mov eax,305419896
lea eax,[ebx+ebx*2];shl eax,8
mov eax,305419896
lea eax,[ebx+ebx*2];shl eax,8
mov eax,305419896
lea eax,[ebx+ebx*2];shl eax,8
mov eax,305419896
lea eax,[ebx+ebx*2];shl eax,8
mov eax,305419896
lea eax,[ebx+ebx*2];shl eax,8
mov eax,305419896
lea eax,[ebx+ebx*2];shl eax,8
mov eax,305419896
lea eax,[ebx+ebx*2];shl eax,8
mov eax,305419896
lea eax,[ebx+ebx*2];shl eax,8
mov eax,305419896
lea eax,[ebx+ebx*2];shl eax,8
mov eax,305419896
lea eax,[ebx+ebx*2];shl eax,8
dec ecx
jnz loop52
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
