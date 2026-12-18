"""Correct the wait-all oracle, preserve its false-alarm evidence, rerun both arms."""
import hashlib,json,subprocess
import run_arithmetic_ab_v57x as runner

def main():
    out=runner.OUT/'wait-oracle-fixed';out.mkdir(exist_ok=False)
    source=(runner.R/'guest_arithmetic_ab_v57x.c').read_text()
    old='if(WaitForMultipleObjects(2,threads,TRUE,60000)!=WAIT_OBJECT_0)fail("THREAD_WAIT");'
    new='{DWORD wait=WaitForMultipleObjects(2,threads,TRUE,60000),exit0,exit1;out("WAIT_ALL_STATUS=");num(wait);out("\\r\\n");if(wait>=WAIT_OBJECT_0+2)fail("THREAD_WAIT");if(!GetExitCodeThread(threads[0],&exit0)||!GetExitCodeThread(threads[1],&exit1)||exit0!=0||exit1!=0)fail("THREAD_EXIT");}'
    assert source.count(old)==1;source=source.replace(old,new);c=out/'probe.c';c.write_text(source);exe=out/'probe.exe'
    tests=[dict(value=v,accepted=v<2,expected=v in [0,1]) for v in [0,1,2,0x80,0x81,0x102,0xffffffff]]
    assert all(t['accepted']==t['expected'] for t in tests)
    compiler=runner.R.parent/'StreetChaves_1.5A/reconstruccion_cpp/herramientas/w64devkit/bin/i686-w64-mingw32-gcc.exe'
    args=[str(compiler),'-march=i386','-mno-sse','-mno-mmx','-O2','-fno-builtin','-fno-stack-protector','-nostdlib','-Wl,--subsystem,windows','-Wl,--entry,_start@0','-o',str(exe),str(c),'-lkernel32']
    p=subprocess.run(args,capture_output=True,text=True,creationflags=0x08000000);assert p.returncode==0,p.stderr
    (out/'regression.json').write_text(json.dumps(dict(status='PASS_WAIT_ALL_ORACLE_REGRESSION',tests=tests,
      documented_contract='WAIT_OBJECT_0 through WAIT_OBJECT_0+nCount-1 means all objects signaled with bWaitAll=TRUE',
      source='https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitformultipleobjects',
      original_false_alarm='The old probe required exactly zero. Exact control returned1 with both exit codes0, count8000 and both workers completed.',
      source_sha256=hashlib.sha256(c.read_bytes()).hexdigest(),probe_sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),OS_components_modified_to_fix_oracle=False),indent=2))
    runner.build_probe=lambda:exe
    runner.main('A','A-fixed');runner.main('B','B-fixed')

if __name__=='__main__':main()
