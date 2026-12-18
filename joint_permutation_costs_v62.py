"""Preserve the temporary's output while fusing three MOVs into XCHG+MOV."""
import argparse,inspect
import dxt_permutation_costs_v61 as benchmark
import direct_386_backend as d
from contracts_v61 import OUT,put
PAIRS=[('keep-temp-EAX','mov edx,eax;mov eax,ecx;mov ecx,edx','xchg eax,ecx;mov edx,ecx'),
 ('keep-temp-no-EAX','mov esi,ebx;mov ebx,edi;mov edi,esi','xchg ebx,edi;mov esi,edi'),
 ('keep-temp-AX','mov dx,ax;mov ax,cx;mov cx,dx','xchg ax,cx;mov dx,cx'),
 ('keep-temp-no-AX','mov si,bx;mov bx,di;mov di,si','xchg bx,di;mov si,di'),
 ('keep-temp-AH-AL','mov cl,ah;mov ah,al;mov al,cl','xchg ah,al;mov cl,al'),
 ('keep-temp-bytes','mov dh,bl;mov bl,ch;mov ch,dh','xchg bl,ch;mov dh,ch'),
 ('CLOCK_CONTROL','mov eax,edx;add eax,1;sub eax,1;xor eax,edx;xor eax,edx;cmp ecx,esi','mov eax,edx;add eax,1;sub eax,1;xor eax,edx;xor eax,edx;cmp ecx,esi')]

def setup():
    benchmark.FORMS=[(n,d.asm(a,0).hex(),d.asm(b,0).hex()) for n,a,b in PAIRS];benchmark.DIR=OUT/'DXTMSFT/joint-permutation-PIT-v62'
    benchmark.put=lambda name,value:put(name.replace('DXTMSFT/permutation-PIT/','DXTMSFT/joint-permutation-PIT-v62/'),value)
    for name in ['build','run','analyze']:
        source=inspect.getsource(getattr(benchmark,name)).replace('win2000-v61-permutation-','win2000-v62-joint-register-').replace('EDX is redefined to zero before the endpoint in MOV-temp-redefined; not assumed dead elsewhere','Original temporary output preserved; no dead-register assumption')
        exec(compile(source,'v62-joint-permutation-'+name,'exec'),benchmark.__dict__)

if __name__=='__main__':
    from diagnostic_costs_v57 import profiles
    ap=argparse.ArgumentParser();ap.add_argument('action',choices=['build','run','analyze']);ap.add_argument('--cpu',choices=[p['name'] for p in profiles()]);a=ap.parse_args();setup()
    if a.action=='run':
        assert a.cpu and (benchmark.DIR/'rom'/a.cpu/'86box.cfg').is_file()
        benchmark.run(a.cpu)
    else:getattr(benchmark,a.action)()
