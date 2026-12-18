"""Copied MMX faults retain the original source PC and trap-frame state."""
import json,struct
from pathlib import Path
import direct_386_backend as d
import test_direct_386_backend as t
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *
O=d.R/'installer-v31';BASE=0x80400000;FRAME=0x82001000
REG={'eax':0x44,'ecx':0x40,'edx':0x3c,'ebx':0x5c,'ebp':0x60,'esi':0x58,'edi':0x54}

def main():
    count=0;rows=[];drivers=json.loads((O/'direct-drivers.json').read_text())['modules']
    for name in ('ntoskrnl.exe','ntkrnlmp.exe'):
        raw=(O/name).read_bytes();m=json.loads((O/(name+'.manifest.json')).read_text());assert d.sha(raw)==m['output_sha256']
        image=t.loaded(raw,BASE);ex={s.name.decode():s.address for s in d.pefile.PE(data=raw).DIRECTORY_ENTRY_EXPORT.symbols if s.name}
        for module in drivers:
            if not module.get('native_ud_aliases'):continue
            driver=Path(module['path']).read_bytes();assert d.sha(driver)==module['sha256']
            for base in (0xf1000000,0xfc400000):
                for alias in module['native_ud_aliases']:
                    for guard in (None,'checksum','size','name','bytes'):
                        u=Uc(UC_ARCH_X86,UC_MODE_32);mapping=t.mapped(u);mapping(BASE,len(image));u.mem_write(BASE,image)
                        mapped_driver=t.loaded(driver,base);mapping(base,len(mapped_driver));u.mem_write(base,mapped_driver)
                        mapping(FRAME-0x2000,0x8000);mapping(0,4096);u.mem_write(0x138,b'\x03')
                        u.mem_write(BASE+ex['KeNumberProcessors'],b'\x01')
                        head=BASE+(0x85bc0 if name=='ntkrnlmp.exe' else 0x815c0);entry=FRAME+0x3000;buf=FRAME+0x4000
                        t.put(u,BASE+ex['KeLoaderBlock'],0);t.put(u,head,entry);t.put(u,head+4,entry);t.put(u,entry,head);t.put(u,entry+4,head)
                        t.put(u,entry+0x18,base);t.put(u,entry+0x20,d.align(module['image_size'],4096)+(4096 if guard=='size' else 0))
                        t.put(u,entry+0x40,module['checksum']+(1 if guard=='checksum' else 0));n=module['module'].upper().encode('utf-16le')
                        t.put(u,entry+0x2c,len(n));t.put(u,entry+0x30,buf);u.mem_write(buf,bytes(len(n)) if guard=='name' else n)
                        ip=base+alias['rva'];t.put(u,FRAME+0x68,ip);t.put(u,FRAME+0x6c,8);t.put(u,FRAME+0x70,0xed7)
                        values={r:0x12345678*(j+1)&0xffffffff for j,r in enumerate(REG)}
                        for r,off in REG.items():t.put(u,FRAME+off,values[r])
                        t.put(u,FRAME+0x74,0x83000000)
                        nbytes=len(bytes.fromhex(alias['restore_bytes']));u.mem_write(base+alias['restore_rva'],b'\xcc'*nbytes)
                        if guard=='bytes':u.mem_write(ip,b'\xcc')
                        u.reg_write(UC_X86_REG_EBP,FRAME);u.reg_write(UC_X86_REG_ESP,FRAME-0x100);u.reg_write(UC_X86_REG_EFLAGS,2)
                        targets={BASE+m['config'][k] for k in ('ret','fallback','fallthrough','pf')}
                        u.hook_add(UC_HOOK_CODE,lambda cpu,at,size,unused:cpu.emu_stop() if at in targets else None)
                        u.emu_start(BASE+m['shim_rva'],0,count=30000)
                        assert u.reg_read(UC_X86_REG_EIP)==BASE+m['config']['fallback']
                        assert t.get(u,FRAME+0x68)==(ip if guard else base+alias['original_fault_rva'])
                        assert t.get(u,FRAME+0x70)==0xed7 and t.get(u,FRAME+0x74)==0x83000000
                        assert all(t.get(u,FRAME+off)==values[r] for r,off in REG.items())
                        want=b'\xcc'*nbytes if guard else bytes.fromhex(alias['restore_bytes'])
                        assert bytes(u.mem_read(base+alias['restore_rva'],nbytes))==want
                        count+=1
        rows.append(dict(kernel=name,sha256=d.sha(raw),passed=True))
    report=dict(status='PASS',cases=count,kernels=rows,scope='Shim-to-native-fault redirection, exact module and opcode guards; no MMX emulation')
    (d.R/'reports/iteration31-native-alias-tests.json').write_text(json.dumps(report,indent=2)+'\n');print(report,flush=True)

if __name__=='__main__':main()
