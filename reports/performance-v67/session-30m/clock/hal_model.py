"""Independent, synthetic QPC tests with an emulated PIT. No actual I/O or VM access."""
from clock_common import *
import struct,itertools
MASK=(1<<64)-1
P=17892
def proofs():
    z,rows,goal=proofset('hal')
    eq=z.BitVecVal
    count16=z.BitVec('count',16);count=z.ZeroExt(16,count16)
    period=z.BitVec('period',32)
    valid=[z.UGE(period,1),z.ULE(period,65535)]
    exact=z.And(count!=0,z.ULE(count,period))
    wide=z.ZeroExt(1,-count)+z.ZeroExt(1,period)
    carry=z.Extract(32,32,wide)==1
    goal('valid-latch-is-carry',valid,carry!=exact)
    goal('do-not-ignore-zero',valid+[count==0],carry!=z.ULE(count,period),'sat')
    goal('offset-in-period',valid+[carry],z.UGE(z.Extract(31,0,wide),period))
    b=z.BitVec('clock_base',64);previous=z.BitVec('previous',64)
    lo=lambda s:z.Extract(31,0,s);hi=lambda s:z.Extract(63,32,s)
    offset=period-count
    low_add=z.ZeroExt(1,lo(b))+z.ZeroExt(1,offset)
    adc=z.Concat(hi(b)+z.ZeroExt(31,z.Extract(32,32,low_add)),z.Extract(31,0,low_add))
    candidate=b+z.ZeroExt(32,offset)
    goal('ADD-ADC',valid+[exact],adc!=candidate)
    goal('missing-carry',valid+[exact,period==P,lo(b)==0xffffffff],z.Concat(hi(b),lo(b)+offset)!=candidate,'sat')
    backwards=z.Or(z.ULT(hi(candidate),hi(previous)),z.And(hi(candidate)==hi(previous),z.ULT(lo(candidate),lo(previous))))
    goal('high-low-order',valid+[exact],backwards!=z.ULT(candidate,previous))
    b1,c1,c2=z.Ints('pulses count1 count2')
    ordinary=[b1>=0,c1>=1,c2>=1,c1<=P,c2<=P,b1+2*P-1<1<<64]
    q1=b1+P-c1;q2=b1+P-c2
    goal('descending-within-one-period',ordinary+[c1>=c2],q2<q1)
    goal('one-base-advance',ordinary, q2+P<=q1)
    goal('uncounted-reload',ordinary+[c1==1,c2==P],q2<q1,'sat')
    goal('unguarded-u64-wrap',valid+[period==P,exact,b==MASK],z.ULT(candidate,b),'sat')
    a,d=z.BitVecs('start64 ticks64',64)
    goal('short-32-delta',[z.ULT(d,1<<32)],z.ZeroExt(32,lo(a+d)-lo(a))!=d)
    goal('long-32-delta',[d==1<<32],z.ZeroExt(32,lo(a+d)-lo(a))!=d,'sat')
    goal('IF0-no-blind-monotonicity',valid+[period==P,count==P,b==2*P,previous==b+1],
         z.ULT(candidate-(previous-candidate),previous),'sat')
    return rows
def emulate():
    hal=image('hal.dll','7c040e3792dbbbccab173e845da9a86bb8e753f2de07f007efba625a18be0d1a')
    assert export(hal,'KeQueryPerformanceCounter')==0x801c
    start=0x8001801c;body=hal.get_data(0x801c,0x103)
    info=json.loads((OUT/'timing.json').read_text())
    assert all(row['active_HAL']['reload']==P for row in info['history'])
    assert body[0x8063-0x801c:0x8072-0x801c].hex()=='f7d9030d90860180734d03c183d200'
    assert body[0x80e5-0x801c:0x80f7-0x801c].hex()=='2bd81bf275223b1d908601807f1a2bc31bd6'
    u=dependency('unicorn')
    from unicorn import x86_const as x
    def check(base,prev,counts,iflag,expected,period=P,base_after=None):
        cpu=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32)
        cpu.mem_map(0x80018000,4096)
        cpu.mem_write(start,body)
        cpu.mem_write(0x80018680,struct.pack('<QQI',base,prev,period))
        cpu.mem_map(0x30000,4096)
        end=0x30000;sp=0x30900;freq=0x30300
        cpu.mem_write(sp,struct.pack('<II',end,freq))
        cpu.mem_write(freq,b'\xaa'*8)
        cpu.reg_write(x.UC_X86_REG_ESP,sp)
        cpu.reg_write(x.UC_X86_REG_ESI,0x11223344)
        cpu.reg_write(x.UC_X86_REG_EBX,0x33445566)
        cpu.reg_write(x.UC_X86_REG_EFLAGS,2+512*iflag)
        seq=[];pcs=[]
        def ctrl(uc,port,width,v,data):
            assert port==0x43 and width==1 and v==0
            seq.append('latched')
        def readbyte(uc,port,width,data):
            assert port==0x40 and width==1
            index,pos=divmod(len(seq),3)
            assert pos in [1,2] and index<len(counts)
            seq.append(pos)
            return counts[index]>>(8*(pos-1))&255
        def track(uc,pc,size,data):
            pcs.append(pc-start+0x801c)
            if pc==0x8001804b and base_after is not None and pcs.count(0x804b)==1:
                uc.mem_write(0x80018680,struct.pack('<Q',base_after))
        cpu.hook_add(u.UC_HOOK_INSN,ctrl,None,1,0,x.UC_X86_INS_OUT)
        cpu.hook_add(u.UC_HOOK_INSN,readbyte,None,1,0,x.UC_X86_INS_IN)
        cpu.hook_add(u.UC_HOOK_CODE,track)
        cpu.emu_start(start,end,count=180)
        result=cpu.reg_read(x.UC_X86_REG_EAX)+(cpu.reg_read(x.UC_X86_REG_EDX)<<32)
        assert cpu.reg_read(x.UC_X86_REG_EIP)==end and result==expected,(base,prev,counts,iflag,result,expected,pcs)
        assert cpu.reg_read(x.UC_X86_REG_ESP)==sp+8
        assert cpu.reg_read(x.UC_X86_REG_ESI)==0x11223344 and cpu.reg_read(x.UC_X86_REG_EBX)==0x33445566
        assert (cpu.reg_read(x.UC_X86_REG_EFLAGS)>>9)&1==iflag
        assert seq==['latched',1,2]*len(counts)
        value=struct.unpack('<Q',cpu.mem_read(freq,8))[0]
        assert value==(1193182 if period else 0xaaaaaaaaaaaaaaaa)
        written=struct.unpack('<Q',cpu.mem_read(0x80018688,8))[0]
        assert written==(expected if period else prev)
        return dict(base=base,base_after=base_after,prev=prev,counts=counts,IF=iflag,result=result,
                    period=period,freq_out=value,retired_in_fixture=len(pcs),changed_branch_points=[hex(p) for p in pcs if p in [0x80ba,0x80d3,0x80f3,0x810d,0x80ad]])
    cases=[]
    for b,c,fl in itertools.product([0,2*P,2**32-1,2**32,2**63-1,MASK],[1,2,P//2,P-1,P],[0,1]):
        cases.append(check(b,0,[c],fl,(b+P-c)&MASK))
    rel=[]
    for fl in [0,1]:
        rel.append(check(0,123,[],fl,0,period=0))
        for c in [0,P+1,65535]:
            counts=[c,1] if fl else [c]
            rel.append(check(2*P,0,counts,fl,3*P-fl))
    rel.append(check(2*P,2*P+1,[P],0,2*P-1))
    rel.append(check(2*P,2*P+1,[P,P-1],1,2*P+1))
    rel.append(check(2*P,0,[P,1],1,4*P-1,base_after=3*P))
    rel.append(check(2*P,0,[P,1],1,2**32+3*P-1,base_after=2**32+2*P))
    rel.append(check(2*P,4*P,[P,P],1,2*P))
    return dict(active_bytes=sha(body),unicorn=u.__version__,normal=cases,special=rel)
if __name__=='__main__':
    p=proofs();res=emulate()
    print(len(res['normal']),len(res['special']),save('hal_model.json',
      dict(sources=SOURCES,z3=dependency('z3').get_version_string(),proofs=p,tests=res,
           scope='Fixed, simulated latches. Synthetic state injections and wrap controls are not observed guest regressions. No IO hardware or OS executed.')))
