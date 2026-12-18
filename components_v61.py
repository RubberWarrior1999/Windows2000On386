"""Independent fresh-byte component tests. Fault recovery is modeled, not NT MM."""
import inspect,json,random,struct
from pathlib import Path
from contracts_v61 import OUT,put
from active_helpers_v58 import R,read,sha
import direct_386_backend as d
import test_direct_386_backend as t
from test_user_native_atomics_v33 import ring3,STACK,TEB,PEB
import build_user_atomics_v35 as builder
from unicorn import *
from unicorn.x86_const import *

EDGE=[0,1,15,16,0x7fffffff,0x80000000,0xffffffff,0x12345678]

def state(u):return dict(regs={n:u.reg_read(r) for n,r in t.REGS.items()},flags=u.reg_read(UC_X86_REG_EFLAGS))

def run_window(code,seed,mode):
    u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u);ip=0x100000;target=0x45000ffe if mode=='cross_readonly' else 0x45000140
    mapping(ip-4096,8192);u.mem_write(ip,code);mapping(0x73006000,16384);mapping(target,4);t.put(u,target,EDGE[seed%8]);old=bytes(u.mem_read(target,4))
    values={n:random.Random(seed+73*j).getrandbits(32) for j,n in enumerate(t.REGS)};values.update(esp=0x73008000,ebp=0x73008100,ecx=target,eax=EDGE[(seed+3)%8]);flags=[2,0x202,0x8d7,0xed7][seed%4]
    for n,r in t.REGS.items():u.reg_write(r,values[n])
    u.reg_write(UC_X86_REG_EFLAGS,flags)
    if mode=='unmapped':u.mem_unmap(target&~4095,4096)
    if mode=='readonly':u.mem_protect(target&~4095,4096,UC_PROT_READ)
    if mode=='cross_readonly':u.mem_protect((target+3)&~4095,4096,UC_PROT_READ)
    if mode=='fetch':u.mem_protect(ip,4096,UC_PROT_READ)
    events=[]
    def fault(cpu,access,at,size,value,_):
        if len(events)>8:return False
        record=dict(access=access,address=at,size=size,PC=cpu.reg_read(UC_X86_REG_EIP)-ip,**state(cpu));events.append(record)
        return False
    u.hook_add(UC_HOOK_MEM_INVALID,fault)
    error=None
    resume=ip
    for attempt in range(10):
        before=len(events)
        try:u.emu_start(resume,ip+len(code),count=100);break
        except UcError as exc:
            if len(events)==before:error=str(exc);break
            event=events[-1];access=event['access'];at=event['address'];resume=u.reg_read(UC_X86_REG_EIP)
            if access==UC_MEM_FETCH_PROT:u.mem_protect(ip,4096,UC_PROT_ALL)
            elif access in [UC_MEM_READ_UNMAPPED,UC_MEM_WRITE_UNMAPPED]:u.mem_map(at&~4095,4096);u.mem_write(target,old)
            elif access in [UC_MEM_READ_PROT,UC_MEM_WRITE_PROT]:u.mem_protect(at&~4095,4096,UC_PROT_ALL)
            else:error=str(exc);break
        except OSError as exc:error='UNICORN_HOST_ERROR: '+str(exc);break
    return dict(endpoint=state(u),memory=bytes(u.mem_read(target,4)).hex(),faults=events,error=error,reached_end=u.reg_read(UC_X86_REG_EIP)==ip+len(code))

def shared_trial(body,at,iat,identity,seed,mode):
    u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u);base=0x50000000;stop=0x49000000;hook=0x47000000;target=0x45000140;ptr=identity['pointer']
    for address,size in [(base+at,len(body)),(base+iat,4),(ptr,32),(STACK-8192,16384),(TEB,4096),(PEB,4096),(stop,4096),(hook,4096),(target,4)]:mapping(address,size)
    u.mem_write(base+at,body);u.mem_write(ptr,bytes.fromhex(identity['implementation_bytes']));u.mem_write(hook,d.asm('mov ecx,[esp+4];add dword ptr [ecx],7;mov edx,0xa5a5a5a5;mov eax,0x31415926;ret 4',hook));t.put(u,base+iat,ptr);t.put(u,STACK,stop);t.put(u,STACK+4,target);t.put(u,target,EDGE[seed%8])
    if mode=='up_signature':u.mem_write(ptr+9,b'\x90')
    if mode=='iat_hook':t.put(u,base+iat,hook)
    if mode=='code_hook':u.mem_write(ptr,d.jump(ptr,hook,5))
    if mode=='readonly':u.mem_protect(target&~4095,4096,UC_PROT_READ)
    if mode=='unmapped':u.mem_unmap(target&~4095,4096)
    values={n:random.Random(seed+37*j).getrandbits(32) for j,n in enumerate(t.REGS)};values.update(esp=STACK,ebp=STACK+0x100);flags=[0x202,0xed7,2,0xcd7][seed%4];faults=[];hook_entries=[]
    def fault(cpu,access,address,size,value,_):
        faults.append(dict(access=access,address=address,size=size,**state(cpu)))
        return False
    def observe(cpu,address,size,_):
        if address==hook:hook_entries.append(state(cpu))
    u.hook_add(UC_HOOK_MEM_INVALID,fault);u.hook_add(UC_HOOK_CODE,observe);start=ring3(u,mapping,base+at,values,flags);error=None
    for attempt in range(4):
        before=len(faults)
        try:u.emu_start(start,stop,count=1000);break
        except UcError as exc:
            if len(faults)==before or faults[-1]['address']!=target:error=str(exc);break
            start=u.reg_read(UC_X86_REG_EIP)
            if mode=='unmapped':u.mem_map(target&~4095,4096);t.put(u,target,EDGE[seed%8])
            elif mode=='readonly':u.mem_protect(target&~4095,4096,UC_PROT_ALL)
            else:error=str(exc);break
        except OSError as exc:error='UNICORN_HOST_ERROR: '+str(exc);break
    return dict(endpoint=state(u),memory=bytes(u.mem_read(target,4)).hex(),faults=faults,hook_entries=hook_entries,error=error,CPL=u.reg_read(UC_X86_REG_CS)&3,reached_end=u.reg_read(UC_X86_REG_EIP)==stop)

def main():
    inv=read(R/'reports/helper-closure-v59/inventory.json');sites={s['id']:s for s in inv['sites']};images={i['image_sha256']:i for i in inv['images']};rows=[]
    for candidate in read(R/'reports/atomic-graph-v60/local-space-cross-reference.json')['inline_demands']:
        site=sites[candidate['site']];raw=Path(images[site['image_sha256']]['path']).read_bytes();assert sha(raw)==site['image_sha256'];pe=d.pefile.PE(data=raw,fast_load=True);old=bytes.fromhex(site['disk']);assert pe.get_data(site['rva'],len(old))==old;new=old.replace(b'\x0f\xc1',b'\x01',1);cases=[]
        for seed in range(16):
            for mode in ['resident','unmapped','readonly','cross_readonly','fetch']:
                a=run_window(old,seed,mode);b=run_window(new,seed,mode);ok=a==b and not a['error'] and a['reached_end'];cases.append(dict(seed=seed,mode=mode,passed=ok,original=a,replacement=b))
        rows.append(dict(site=site['id'],module=site['module'],RVA=site['rva'],original=old.hex(),replacement=new.hex(),cases=cases,passed=all(c['passed'] for c in cases),integration_certificate=None,known_references=next(h for h in inv['helpers'] if h['id']==site['helper'])['references'],remaining_obligations=['All indirect entries and code readers, including selectors and self-restoration writes','Actual 386/486 #PF delivery and NT memory-manager/COW recovery','Whole OS concurrent execution and application validation','Certified layout/relocation and CPU selector update']))
    h=max(inv['helpers'],key=lambda h:len(h['sites']));g=next(r for r in read(R/'reports/helper-closure-v59/external-code-read-contracts.json')['records'] if r['source_helper']==h['id']);iat=g['guard']['iat_rva'];old,identity=builder.helper('InterlockedIncrement',iat,h['start'])
    raw=Path(images[h['image_sha256']]['path']).read_bytes();assert sha(raw)==h['image_sha256'];assert d.pefile.PE(data=raw,fast_load=True).get_data(h['start'],h['bytes'])==old
    source=inspect.getsource(builder.helper).replace("'push ecx','mov ecx,eax','mov eax,[esp+4]','mov [esp+4],ecx','pop ecx'","'xchg eax,[esp]'");ns=dict(builder.__dict__);exec(compile(source,'v61-independent-shared-candidate','exec'),ns);new,_=ns['helper']('InterlockedIncrement',iat,h['start']);shared=[]
    for seed in range(16):
        for mode in ['recognized','up_signature','iat_hook','code_hook','readonly','unmapped']:
            a=shared_trial(old,h['start'],iat,identity,seed,mode);b=shared_trial(new,h['start'],iat,identity,seed,mode);shared.append(dict(seed=seed,mode=mode,passed=a==b and not a['error'] and a['reached_end'] and a['CPL']==3,original=a,replacement=b))
    put('component-tests.json',dict(windows=rows,shared_helper=dict(helper=h['id'],sites=55,old_bytes=len(old),new_bytes=len(new),cases=shared,passed=all(x['passed'] for x in shared)),tests=sum(len(r['cases']) for r in rows)+len(shared),all_passed=all(r['passed'] for r in rows) and all(x['passed'] for x in shared),scope='Fresh source-bound Unicorn differential execution and host-modeled permission repair/resume. This is not hardware #PF or Windows COW/unwind certification.',new_integration_certificates=0))
    print('COMPONENTS',sum(len(r['cases']) for r in rows)+len(shared),'cases; window passes',[r['passed'] for r in rows],'shared',all(x['passed'] for x in shared),flush=True)

if __name__=='__main__':main()
