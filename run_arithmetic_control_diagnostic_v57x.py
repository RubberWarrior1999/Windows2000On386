"""Diagnose the control's thread wait without changing any OS component."""
import hashlib,json,subprocess
import run_arithmetic_ab_v57x as runner

def main():
    out=runner.OUT/'thread-diagnostic';out.mkdir(exist_ok=False)
    source=(runner.R/'guest_arithmetic_ab_v57x.c').read_text()
    substitutions=[
      ('static volatile LONG counter;','static volatile LONG counter;\nstatic volatile DWORD entered[2],progress[2],finished[2];'),
      ('DWORD i;(void)unused;for(i=0;i<4000;i++)increment_api(&counter);return 0;',
       'DWORD i,id=(DWORD)unused;entered[id]=1;for(i=0;i<4000;i++){progress[id]=i;increment_api(&counter);}finished[id]=1;return 0;'),
      ('threads[1]=CreateThread(0,0,worker,0,0,0);','threads[1]=CreateThread(0,0,worker,(void*)1,0,0);'),
      ('if(WaitForMultipleObjects(2,threads,TRUE,60000)!=WAIT_OBJECT_0)fail("THREAD_WAIT");',
       '{DWORD wait=WaitForMultipleObjects(2,threads,TRUE,60000),err=GetLastError(),exit0=0,exit1=0;GetExitCodeThread(threads[0],&exit0);GetExitCodeThread(threads[1],&exit1);out("THREAD_DIAG wait=");num(wait);out(" error=");num(err);out(" count=");num(counter);out(" exit0=");num(exit0);out(" exit1=");num(exit1);for(i=0;i<2;i++){out(" entered=");num(entered[i]);out(" progress=");num(progress[i]);out(" finished=");num(finished[i]);}out("\\r\\n");if(wait!=WAIT_OBJECT_0)fail("THREAD_WAIT");}')]
    for old,new in substitutions:
        assert source.count(old)==1,old;source=source.replace(old,new)
    c=out/'probe.c';c.write_text(source);exe=out/'probe.exe'
    compiler=runner.R.parent/'StreetChaves_1.5A/reconstruccion_cpp/herramientas/w64devkit/bin/i686-w64-mingw32-gcc.exe'
    args=[str(compiler),'-march=i386','-mno-sse','-mno-mmx','-O2','-fno-builtin','-fno-stack-protector','-nostdlib','-Wl,--subsystem,windows','-Wl,--entry,_start@0','-o',str(exe),str(c),'-lkernel32']
    p=subprocess.run(args,capture_output=True,text=True,creationflags=0x08000000);assert p.returncode==0,p.stderr
    (out/'build.json').write_text(json.dumps(dict(source_sha256=hashlib.sha256(c.read_bytes()).hexdigest(),exe_sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),arguments=args,OS_components_modified=False),indent=2))
    runner.build_probe=lambda:exe;runner.main('A','A-thread-diagnostic')

if __name__=='__main__':main()
