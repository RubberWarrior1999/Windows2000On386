"""Fresh byte execution of each of 55 helper copies before the Windows run."""
import inspect,struct
from dxt_windows_v65 import *
def main():
    import components_v61 as C
    source=inspect.getsource(C.shared_trial).replace('(base+at,len(body))','(base,0x200000)').replace('return dict(endpoint=state(u),','return dict(counters=list(struct.unpack("<110I",u.mem_read(base+COUNTS,440))),endpoint=state(u),')
    meta=read(LAB/'instrumentation.json');ns=dict(C.__dict__,COUNTS=meta['counter_RVA'],struct=struct);exec(compile(source,'v65-counter-gate','exec'),ns);run=ns['shared_trial'];inv,h,im,iat,identity,old,new=candidate();raw=(LAB/'DXT65.DLL').read_bytes();pe=D.pefile.PE(data=raw);rows=[]
    for site in meta['sites']:
        patch=pe.get_data(site['RVA'],6);assert patch[0]==0xe8 and patch[5]==0x90;at=site['RVA']+5+struct.unpack_from('<i',patch,1)[0];n=site['index'];text=inspect.getsource(B.helper).replace("'native:','pop eax'",f"'native:','pushfd','lock inc dword ptr [eax+{meta['counter_RVA']+8*n}]','popfd','pop eax'").replace("'relay:',",f"'relay:','pushfd','lock inc dword ptr [eax+{meta['counter_RVA']+8*n+4}]','popfd',");namespace=dict(B.__dict__);exec(text,namespace);body,_=namespace['helper']('InterlockedIncrement',iat,at);assert pe.get_data(at,len(body))==body
        for mode in ('recognized','iat_hook'):
            a=run(old,h['start'],iat,identity,n,mode);b=run(body,at,iat,identity,n,mode);counters=b.pop('counters');a.pop('counters');expected=[0]*110;expected[2*n+(mode=='iat_hook')]=1
            assert a==b and counters==expected and b['reached_end'] and not b['error'],(n,mode,a,b,counters)
            rows.append(dict(index=n,helper_RVA=at,mode=mode,passed=True,counter_index=2*n+(mode=='iat_hook')))
    save('Windows/counter-gate.json',dict(rows=rows,cases=len(rows),passed=True,DLL_sha256=sha(LAB/'DXT65.DLL'),scope='Unicorn CPL3 direct differential execution; neither Windows coverage nor exception/integration certification'))
    print('Joint counter gate passed',len(rows))
if __name__=='__main__':main()
