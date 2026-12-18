"""Independent execution checks for the portable abstraction and full products."""
import json,random
import constant_fold_v56 as f
import arithmetic_knownbits_v56 as k
from test_lea_mov_v52 import execute as oracle

def main():
    rng=random.Random(5600386);comparisons=0
    fixtures=['mov ecx,129;mov eax,0x417a000;mul ecx;cmp edx,2',
        'mov al,255;mov bl,255;mul bl;cmp edx,2','mov ah,129;mov al,250;imul ah;cmp ecx,edx',
        'mov ax,65535;mov cx,65534;mul cx;cmp ecx,edx','mov ax,0x8000;mov cx,-1;imul cx;cmp ecx,edx',
        'mov eax,0x80000000;mov ecx,-1;imul ecx;cmp ecx,edx',
        'mov eax,0xffffffff;mov ecx,0xffffffff;mul ecx;cmp ecx,edx',
        'imul edx,eax,-10;cmp ecx,edx','imul ecx,eax,-100;cmp ecx,edx',
        'xor ax,ax;mov cl,4;shl eax,cl;cmp ecx,edx','and ecx,0xe0;or cl,4;shl eax,cl;cmp ecx,edx',
        'mov bx,0xffff;mov si,7;lea ax,[bx+si-128];cmp ecx,edx',
        'xor eax,eax;mov ah,0xff;movsx ebx,ah;movzx edx,ax;cmp ecx,edx',
        'and eax,0xff00ff00;or ebx,0xf0f0f0f0;xor edx,0x55555555;not ax;cmp ecx,edx',
        'sar eax,7;shr bx,3;rol ah,5;ror edx,17;cmp ecx,edx',
        'cdq;cwd;cwde;cbw;cmp ecx,edx','xor eax,eax;imul edx,eax,28;cmp ecx,edx']
    for text in fixtures:
        raw=f.d.asm(text,0);instructions=f.s.m.instructions(raw)
        for n in range(96):
            masks=[rng.getrandbits(32) if n%3 else 0xffffffff if n%2 else 0 for _ in k.GPRS]
            values=[rng.getrandbits(32) for _ in k.GPRS];values[k.INDEX['esp']]=0x90000
            state=tuple((v&m,m) for v,m in zip(values,masks))
            for i in instructions:state=k.transfer(i,state)
            actual=oracle(raw,32,values,0x202)[0]
            for reg,(value,mask),got in zip(k.GPRS,state,actual):assert got&mask==value&mask,(text,reg,hex(mask),hex(value),hex(got))
            comparisons+=1
    # Explicit CFG regression: a second predecessor must destroy a constant;
    # a loop counter is a write even if the back edge is taken.
    fixed=tuple(k.constant(0x81) if r=='ecx' else (0,0) for r in k.GPRS)
    merged=k.join(fixed,k.TOP);assert merged==k.TOP
    loop=f.s.m.instructions(bytes.fromhex('e200'))[0]
    assert k.read_reg(k.transfer(loop,fixed),'ecx')==k.constant(0x80)
    f.s.v.dump(f.O/'knownbits-tests.json',dict(status='PASS',independent_execution_contexts=comparisons,
        full_GPR_containers_checked=True,partial_registers_and_signed_unsigned_products=True,
        upper_halves_not_presumed_zero=True,CFG_join_and_LOOP_regressions=True))
    print('V56 KNOWN BITS PASS',comparisons,flush=True)

if __name__=='__main__':main()
