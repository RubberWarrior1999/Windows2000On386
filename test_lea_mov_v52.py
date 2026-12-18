"""Independent Unicorn differentials for every destination, including SP/ESP."""
import json,random
import lea_mov_v52 as lm
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16,UC_MODE_32
from unicorn import x86_const as ux
O=lm.O
def execute(raw,mode,inputs,flags):
    u=Uc(UC_ARCH_X86,UC_MODE_32 if mode==32 else UC_MODE_16);u.mem_map(0,0x10000);u.mem_write(0x1000,raw)
    for r,v in zip(lm.R32,inputs):u.reg_write(getattr(ux,'UC_X86_REG_'+r.upper()),v)
    u.reg_write(ux.UC_X86_REG_EFLAGS,flags);u.emu_start(0x1000,0x1000+len(raw),count=100)
    return [u.reg_read(getattr(ux,'UC_X86_REG_'+r.upper())) for r in lm.R32],u.reg_read(ux.UC_X86_REG_EFLAGS),u.reg_read(ux.UC_X86_REG_EIP)
def main():
    data=json.loads((O/'templates.json').read_text());rng=random.Random(52);count=0;forms=[]
    for f in data['families']:
        if not f['alternatives']:continue
        mode=f['mode'];original=bytes.fromhex(f['original']);oi=next(lm.decoder(mode).disasm(original,0))
        for dst in range(8):
            old=bytearray(original);old[oi.modrm_offset]=(old[oi.modrm_offset]&0xc7)|(dst<<3);old=bytes(old)
            for new in lm.alternatives(old,mode):
                proof=lm.prove(old,new,mode)
                if proof['result']!='unsat':continue
                for n in range(32):
                    inputs=[rng.getrandbits(32) for _ in range(8)];flags=2|(rng.getrandbits(12)&0xcd5)
                    a=execute(old,mode,inputs,flags);b=execute(new,mode,inputs,flags);assert a==b,(old.hex(),new.hex(),a,b)
                    count+=1
                forms.append(dict(mode=mode,old=old.hex(),new=new.hex()))
    (O/'model-tests.json').write_text(json.dumps(dict(status='PASS',comparisons=count,forms=forms,
        full_eight_GPRs=True,full_EFLAGS=True,next_EIP=True,random_high_halves=True,mode16_and32=True,
        scope='Endpoint differential only; independent ROM handlers supply debugger/fetch fault evidence.'),indent=2)+'\n')
    print('LEA MOV INDEPENDENT PASS',count,len(forms),flush=True)
if __name__=='__main__':main()
