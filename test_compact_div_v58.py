"""Real-byte function tests and memory observers; not an OS exception certificate."""
import hashlib,json,struct
from pathlib import Path
from investigate_boot_v58 import OUT
from portable_arithmetic_proofs_v56 import dependency

def main():
    root=OUT/'compact-div';manifest=json.loads((root/'manifest.json').read_text());pe=dependency('pefile');u=dependency('unicorn');x=__import__('unicorn.x86_const',fromlist=['*'])
    old=Path(manifest['source']).read_bytes();new=Path(manifest['path']).read_bytes();assert hashlib.sha256(old).hexdigest()==manifest['source_sha256'] and hashlib.sha256(new).hexdigest()==manifest['sha256']
    from recover_windows_v57x import FAT16,O
    fs=FAT16(O/'native-functional-baseline/disk.img')
    try:ntdll=fs.content('/WINNT.1/SYSTEM32/NTDLL.DLL')
    finally:fs.close()
    nt=pe.PE(data=ntdll);nt.relocate_image(0x77000000);ntimage=nt.get_memory_mapped_image();memmove=next(e.address for e in nt.DIRECTORY_ENTRY_EXPORT.symbols if e.name==b'memmove')
    regs={name:getattr(x,'UC_X86_REG_'+name.upper()) for name in ['eax','ebx','ecx','edx','esi','edi','ebp','esp']};inverse={r['new_RVA']:r['old_RVA'] for r in manifest['mapping']}
    returns={r['new_RVA']+len(bytes.fromhex(r['new'])):r['old_RVA']+len(bytes.fromhex(r['old'])) for r in manifest['mapping'] if bytes.fromhex(r['old'])[:1]==b'\xe8'}
    class VM:
        def __init__(self,raw,base,changed):
            self.vm=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);self.base=base;self.changed=changed;self.trace=[];self.tracing=False;self.fault=None
            p=pe.PE(data=raw);p.relocate_image(base);image=p.get_memory_mapped_image();self.vm.mem_map(base,(len(image)+4095)&~4095);self.vm.mem_write(base,image)
            self.vm.mem_map(0x77000000,(len(ntimage)+4095)&~4095);self.vm.mem_write(0x77000000,ntimage)
            slot=next(i.address for d in p.DIRECTORY_ENTRY_IMPORT for i in d.imports if d.dll.lower()==b'ntdll.dll' and i.name==b'memmove')
            self.vm.mem_write(slot,struct.pack('<I',0x77000000+memmove))
            self.vm.mem_map(0x20000000,0x10000);self.vm.mem_map(0x21000000,4096);self.vm.mem_map(0x22000000,4096)
            def mem(vm,access,address,size,value,unused):
                if self.tracing:
                    pc=vm.reg_read(x.UC_X86_REG_EIP)-base;normalized=inverse.get(pc,pc) if changed else pc
                    if access==u.UC_MEM_WRITE and size==4 and changed and value-base in returns:value=base+returns[value-base]
                    self.trace.append((access,address,size,value if access==u.UC_MEM_WRITE else None,normalized))
            def invalid(vm,access,address,size,value,unused):
                pc=vm.reg_read(x.UC_X86_REG_EIP)-base;self.fault=dict(access=access,address=address,size=size,pc=inverse.get(pc,pc) if changed else pc,regs={r:vm.reg_read(v) for r,v in regs.items()},flags=vm.reg_read(x.UC_X86_REG_EFLAGS));return False
            self.vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,mem);self.vm.hook_add(u.UC_HOOK_MEM_INVALID,invalid)
        def run(self,n,capacity=10,trace=False,readonly=False):
            vm=self.vm;self.trace=[];self.tracing=trace;self.fault=None
            vm.mem_protect(0x21000000,4096,u.UC_PROT_ALL);vm.mem_write(0x21000000,b'\x5a\xa5'*32)
            vm.mem_write(0x20007000,bytes(0x1000));sp=0x20007800;vm.mem_write(sp,struct.pack('<4I',0x22000000,n,0x21000000,capacity))
            for k,(r,v) in enumerate(regs.items()):vm.reg_write(v,sp if r=='esp' else (0x13579bdf*(k+1))&0xffffffff)
            vm.reg_write(x.UC_X86_REG_EFLAGS,0x202)
            if readonly:vm.mem_protect(0x21000000,4096,u.UC_PROT_READ)
            try:vm.emu_start(self.base+0x4d866,0x22000000,count=20000)
            except u.UcError as error:
                if not readonly or self.fault is None:raise RuntimeError((str(error),self.fault,hex(vm.reg_read(x.UC_X86_REG_EIP)))) from error
            if not readonly:assert vm.reg_read(x.UC_X86_REG_EIP)==0x22000000
            return dict(regs={r:vm.reg_read(v) for r,v in regs.items()},flags=vm.reg_read(x.UC_X86_REG_EFLAGS),output=bytes(vm.mem_read(0x21000000,64)).hex(),fault=self.fault)
    cases=0;traces=0;faults=[];allhash=hashlib.sha256()
    for base in [0x7c570000,0x51000000]:
        a,b=VM(old,base,False),VM(new,base,True)
        for n in range(1,6000):
            traced=n in [1,9,10,11,15,16,28,99,100,101,128,999,1000,4999,5000,5999]
            ar,br=a.run(n,trace=traced),b.run(n,trace=traced);assert ar==br,(hex(base),n,ar,br)
            if traced:
                assert a.trace==b.trace,('Memory event trace',n,next(((aa,bb) for aa,bb in zip(a.trace,b.trace) if aa!=bb),None),len(a.trace),len(b.trace));traces+=1
            allhash.update(bytes.fromhex(ar['output']));cases+=1
        for n in [1,10,15,99,100,101,5999]:
            ar,br=a.run(n,readonly=True),b.run(n,readonly=True);assert ar['fault']==br['fault'];faults.append(dict(base=hex(base),input=n,fault=ar['fault']))
        print('COMPACT FUNCTION PASS',hex(base),5999,flush=True)
    report=dict(status='PASS_NORMAL_FUNCTION_AND_STOPPED_FAULT_CONTEXT_MODELS',cases=cases,memory_traces=traces,fault_cases=len(faults),faults=faults,output_sha256=allhash.hexdigest(),
      all_GPR_and_EFLAGS_equal_at_return=True,normal_memory_access_addresses_sizes_and_order_equal=True,
      normalization='Instruction PCs mapped through explicit relayout; only typed CALL return-address writes normalized; jump-table target values intentionally retargeted',
      scope='Unicorn flat32 model, full real function/callees. No Windows exception dispatch, CPL transition, resume-after-page-fault, concurrency, or stability certificate.',
      certified_assignable_bytes=0,production_promoted=False)
    (root/'function-tests.json').write_text(json.dumps(report,indent=2));print('COMPACT FUNCTION TESTS',cases,traces,len(faults))
if __name__=='__main__':main()
