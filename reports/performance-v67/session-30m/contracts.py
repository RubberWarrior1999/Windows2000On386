"""Small independently checkable local obligations. No global concurrency inference."""
from hot import *
from validate_compact_v56 import z
out=D/'smt';out.mkdir(exist_ok=True)
def ask(name,bad,want='unsat'):
    s=z.Solver();s.set(timeout=7000);s.add(bad)
    data=s.to_smt2().encode();(out/(name+'.smt2')).write_bytes(data);got=str(s.check())
    q=dict(name=name,status=got,expected=want,sha=sha(data))
    if got=='sat':q['model']=str(s.model())
    if got=='unknown':q['reason']=s.reason_unknown()
    queries.append(q);(out/'results.json').write_text(json.dumps(queries,indent=2))
    assert want==got,q
queries=[]
v,m,a,b,c,d,flags,ea,eb,ptr,sp=z.BitVecs('slot memory a b c d flags ecx edx ptr sp',32)
def bv(n):return z.BitVecVal(n,32)
def arithmetic(x,y,sub):
    r=x-y if sub else x+y
    cf=z.ULT(x,y) if sub else z.ULT(r,x)
    of=((x^y) if sub else ~(x^y))&(x^r)
    parity=z.BoolVal(True)
    for i in range(8):parity=z.Xor(parity,z.Extract(i,i,r)==1)
    return z.If(cf,bv(1),bv(0))|z.If(parity,bv(4),bv(0))|((x^y^r)&16)|z.If(r==0,bv(64),bv(0))|(z.LShR(r,24)&128)|(z.LShR(of,20)&2048)
for pair in pairs:
    for n,w in enumerate(pair['rewrites']):
        oldb=bytes.fromhex(w['before']);newb=bytes.fromhex(w['after'])
        assert oldb[:1]==b'\xbf' and oldb[5:7]==b'\x8b\x45' and oldb[8:]==b'\x01\xc7'
        assert newb[:2]==b'\x8b\x7d' and newb[3:] in (b'',bytes.fromhex('83c704'))
        x=int.from_bytes(oldb[1:5],'little');y=newb[-1] if len(newb)>3 else 0
        # EAX is scratch. Compare EDI, slot read, next CMP flags and all other live inputs.
        ao=bv(x)+v;an=v+bv(y)
        ask('address-'+hex(pair['site_RVA'])+'-'+str(n),z.Or(ao!=an,
            sp+int.from_bytes(oldb[7:8],'little',signed=True)!=sp+int.from_bytes(newb[2:3],'little',signed=True),
            arithmetic(ao,bv(65536),True)!=arithmetic(an,bv(65536),True)))
ask('negative-live-eax-before-kill',a!=v,'sat')
ask('negative-intermediate-add-flags',arithmetic(bv(0),v,False)!=(flags&0x8d5),'sat')
ask('negative-forget-offset',v+4!=v,'sat')
# Conditional exchange refinement for a matching private PUSHAD frame.
ask('exchange-value-and-address',z.And(ea==ptr,eb==v,z.Or(ea!=ptr,eb!=v,(flags&~0x8d5|0x44)!=(flags&~0x8d5|arithmetic(m,m,True)))))
ask('negative-stale-private-slot',z.And(ea==ptr,eb!=v),'sat')
# One successful atomic XCHG per thread is equivalent in either total order.
def xchg(state,write):return write,state
def cas(state,cmp,write):return z.If(state==cmp,write,state),state
def loop(state,expected,write):
    mid,ret=cas(state,expected,write);end,other=cas(mid,ret,write)
    return z.If(expected==ret,mid,end),z.If(expected==ret,ret,other)
def mismatch(p,q):return z.Or(*[x!=y for x,y in zip(p,q)])
for label,first,second in [('AB',a,b),('BA',b,a)]:
    u,ret=xchg(m,first);f,res=xchg(u,second)
    alt,rr=loop(m,c,first);end,ss=loop(alt,d,second)
    ask('two-atomic-orders-'+label,mismatch((f,ret,res),(end,rr,ss)))
ask('negative-failed-CAS-has-extra-write',m!=c,'sat')
ask('negative-split-XADD-lost-update',z.And(a==1,b==1,m+b!=m+a+b),'sat')
ask('negative-split-CAS-double-success',z.And(c==m,d==m,a!=m,b!=m,a!=b,z.And(c==m,d==m),z.Not(z.Or(z.And(c==m,d==a),z.And(d==m,c==b)))),'sat')
ask('negative-split-XCHG-both-return-old',z.And(a!=m,b!=m,z.Not(z.Or(b==m,a==m))),'sat')
ask('up-xadd-value-and-address-order',z.Or(m+a!=a+m,arithmetic(m,a,False)!=arithmetic(a,m,False)))
ask('cas-failure-writeback',z.And(m!=c,cas(m,c,b)[0]!=m))
ask('cas-success-write',z.And(m==c,cas(m,c,b)[0]!=b))
ask('negative-suppress-failed-write',z.And(m!=c,z.If(m==c,1,0)!=1),'sat')
ask('negative-guard-page-crossing',z.And(z.UGT(ptr&4095,4092),z.LShR(ptr+3,12)!=z.LShR(ptr,12)),'sat')
print(len(queries),'SMT',sum(x['status']=='unsat' for x in queries),'UNSAT')
