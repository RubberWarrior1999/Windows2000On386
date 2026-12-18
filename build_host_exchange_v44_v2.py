"""Extend the preserved 84-case harness with six genuine argument-alias cases."""
import json,hashlib,subprocess,time
import direct_386_backend as d
R=d.R;O=R/'reports/exchange-v44'

def main():
    source=(R/'native_exchange_pages_v44.c').read_text();assert not (O/'native-pages-90-result.json').exists()
    source=source.replace('returnValue,returnFlags;','returnValue,returnFlags,returnEdx;')
    source=source.replace('movl %eax,_returnValue\\nmovl _savedEsp','movl %eax,_returnValue\\nmovl %edx,_returnEdx\\nmovl _savedEsp')
    source=source.replace('returnValue=SENTINEL;returnFlags=0;','returnValue=SENTINEL;returnFlags=0;returnEdx=0;')
    source=source.replace('text(" FLAGS=");hex(returnFlags);','text(" EDX_RETURN=");hex(returnEdx);text(" FLAGS=");hex(returnFlags);')
    source=source.replace('native-pages.txt','native-pages-90.txt').replace('cow-backing.bin','cow-backing-v2.bin')
    needle='VirtualFree(region,0,MEM_RELEASE);VirtualFree(custom,0,MEM_RELEASE);'
    assert source.count(needle)==1
    extra=r'''
            reset();custom=(BYTE*)VirtualAlloc(0,16384,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);customBase=(DWORD)custom+16384;customLimit=(DWORD)custom;customS=(DWORD)custom+12288-8;
            target=(volatile LONG*)(customS+6);
            {DWORD aliasOld=((DESIRED&0xffff)<<16)|((DWORD)target>>16);
             invoke(code+which*128,target,(LONG)DESIRED,customS);record(names[which],up,"POINTEE_OVERLAPS_ARGUMENT_NO_CONCURRENCY");
             check(events==0 && returnValue==aliasOld && (DWORD)*target==DESIRED,"OVERLAP OLD VALUE AND WRITE");
             if(which==2)check(returnEdx!=DESIRED,"ARGUMENT REREAD CHANGES FINAL EDX");else check(returnEdx==DESIRED,"ORIGINAL FINAL EDX PRESERVED");}
            VirtualFree(custom,0,MEM_RELEASE);
'''
    source=source.replace(needle,needle+extra);src=O/'native-pages-90-source.c';src.write_text(source)
    compiler=R.parent/'StreetChaves_1.5A/reconstruccion_cpp/herramientas/w64devkit/bin/i686-w64-mingw32-gcc.exe';exe=O/'native-pages-90.exe'
    args=[str(compiler),'-march=i386','-mno-sse','-mno-mmx','-O2','-fno-builtin','-fno-stack-protector','-nostdlib','-Wl,--subsystem,windows','-Wl,--entry,_start@0','-o',str(exe),str(src),'-lkernel32']
    subprocess.run(args,check=True,capture_output=True,text=True);start=time.monotonic();p=subprocess.run([str(exe)],creationflags=subprocess.CREATE_NO_WINDOW,timeout=90)
    log=(O/'native-pages-90.txt').read_text();assert p.returncode==0 and 'END FAILURES=0' in log,log[-2000:]
    cases=[x for x in log.splitlines() if x.startswith('CASE ')];assert len(cases)==90
    assert log.count('POINTEE_OVERLAPS_ARGUMENT_NO_CONCURRENCY')==6
    assert log.count('POINTEE_OVERLAPS_ARGUMENT_NO_CONCURRENCY EVENTS=0')==6
    report=dict(status='PASS',cases=len(cases),captured_exceptions=log.count('FAULT PC_OFFSET='),source=str(src),source_sha256=hashlib.sha256(src.read_bytes()).hexdigest(),
        exe=str(exe),exe_sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),compiler_command=args,log=str(O/'native-pages-90.txt'),
        original_84_case_evidence_preserved=True,real_host_Windows_WOW64_not_NT5_guest=True,no_performance_claim=True,
        real_OS_COW=True,write_fault_retries=True,argument_page_removed_after_initial_read=True,pointee_argument_alias_without_other_thread=True,
        UP_and_MP_variants=True,visible_windows=False,elapsed_seconds=time.monotonic()-start)
    (O/'native-pages-90-result.json').write_text(json.dumps(report,indent=2)+'\n');print('NATIVE PAGE/ALIAS REGRESSION PASS',len(cases),'cases',flush=True)

if __name__=='__main__':main()
