from dxt_v65 import *
from bit_demand_v65 import demand,backward
from contract_library_v64 import ProofCache
def main():
    z=dependency('z3');cache=ProofCache(O/'math/SMT',z);rows=[]
    for width in (8,16,32):
        x,y=z.BitVecs('x'+str(width)+' y'+str(width),width);full=(1<<width)-1
        for op,k in [('and',0xf0),('or',0x81),('xor',0x5a),('add',73),('sub',91),('mul',365),('mul',-76),('shl',2),('shr',3),('sar',3),('neg',0),('movzx',width//2),('movsx',width//2)]:
            def expr(v):
                if op=='and':return v&k
                if op=='or':return v|k
                if op=='xor':return v^k
                if op=='add':return v+k
                if op=='sub':return v-k
                if op=='mul':return v*k
                if op=='neg':return -v
                if op=='shl':return v<<k
                if op=='shr':return z.LShR(v,k)
                if op=='sar':return v>>k
                return z.ZeroExt(width-k,z.Extract(k-1,0,v)) if op=='movzx' else z.SignExt(width-k,z.Extract(k-1,0,v))
            for mask in (full,full>>1,0xf0&full,1):
                needed=demand(op,k,mask,width);domain=(x&needed)==(y&needed);different=(expr(x)&mask)!=(expr(y)&mask)
                proof=cache.equivalence(domain,different,dict(width=width,operation=op,constant=k,observed=mask,needed=needed,scope='Bit influence local theorem'),paths=[z.BoolVal(True)])
                assert proof['normal_state_proved'];rows.append(dict(width=width,operation=op,constant=k,observed=mask,needed=needed,proof=proof))
    save('math/bit-demand.json',dict(rows=rows,proved=len(rows),cache_metrics=cache.metrics,example=backward([('mul',109),('add',9),('and',0xf0)],0xff),architectural_flags_checked=False,source_windows_integrated=0))
    print('Bit demand theorems',len(rows))
if __name__=='__main__':main()
