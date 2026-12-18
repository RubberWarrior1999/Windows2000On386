"""Execute compiled ABI wrapper against both actual helpers before Windows."""
import json,struct,subprocess,sys
from pathlib import Path
from test_maxperf_component_v54 import Machine,STACK,END,t
from unicorn.x86_const import UC_X86_REG_ESP
from perf_storage_v59 import R,sha
from storage_budget_v66 import OUT


def main():
    name=sys.argv[1] if len(sys.argv)>1 else 'msvcrt-integration';assert name in ['msvcrt-integration','msvcrt-integration-r2','msvcrt-integration-r3','msvcrt-integration-r4','msvcrt-integration-r5']
    folder=OUT/name;build=json.loads((folder/'build.json').read_text());cc=Path(build['arguments'][0])
    text=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),'--defined-only',str(folder/'probe.exe')],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout
    symbols={line.split()[-1]:int(line.split()[0],16) for line in text.splitlines() if len(line.split())==3};wrapper=symbols['_call_context']
    machines=[]
    for spec in build['extra_files']:
        m=Machine(Path(spec['source']).read_bytes(),0x50000000);m.run(0)
        payload=t.loaded((folder/'probe.exe').read_bytes(),0x400000);m.mapping(0x400000,len(payload));m.u.mem_write(0x400000,bytes(payload));machines.append(m)
    for word in [0,0xffff,*range(0,65536,257)]:
        results=[]
        for m in machines:
            frame=struct.pack('<5I',END,0x500040dc,word,(0x13579bdf+word*0x10101)&0xffffffff,STACK+4096)
            m.u.mem_write(STACK,frame);m.u.reg_write(UC_X86_REG_ESP,STACK);m.u.emu_start(wrapper,END,count=3000)
            assert m.u.reg_read(UC_X86_REG_ESP)==STACK+4;results.append(bytes(m.u.mem_read(STACK+4096,36)))
        assert results[0]==results[1],word
    report=dict(status='PASS_COMPILED_WRAPPER',cases=258,probe_SHA256=sha(folder/'probe.exe'),
        all_nine_record_words_equal=True,outer_stack_restored=True,scope='Unicorn wrapper sanity; Windows evidence still required')
    (folder/'wrapper-sanity.json').write_text(json.dumps(report,indent=2));print(report,flush=True)


if __name__=='__main__':main()
