"""Build a real-API workload with explicit token and Interlocked phases."""
import json,subprocess
from perf_storage_v59 import R,sha
from build_checkpoint_probes_v58 import build
OUT=R/'reports/performance-v64/profile-workload'

def main():
    OUT.mkdir(exist_ok=False);source=(R/'profile_workload_perf_v63.c').read_text()
    source=source.replace('B63PROF','B64PROF').replace('P63RES','P64RES').replace('V63 PROFILE','V64 PROFILE')
    anchor='    v63_phase[7]=failures;v63_phase[1]=0x63d00d;'
    assert source.count(anchor)==1
    extra='''    v63_phase[1]=4;
    for(i=0;i<128;i++){
        HANDLE token=0;if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))failures++;
        else if(!CloseHandle(token))failures++;
    }
    v63_phase[1]=5;
    {
        typedef LONG (WINAPI *ATOMIC_FN)(volatile LONG*);
        ATOMIC_FN increment=(ATOMIC_FN)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"),"InterlockedIncrement");
        ATOMIC_FN decrement=(ATOMIC_FN)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"),"InterlockedDecrement");
        volatile LONG counter=0;
        if(!increment||!decrement)failures++;
        else for(i=0;i<256;i++){if(increment(&counter)!=1)failures++;if(decrement(&counter)!=0)failures++;}
        if(counter)failures++;
    }
    path[0]=windows[0];logfd=CreateFileA(path,GENERIC_WRITE,FILE_SHARE_READ,0,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,0);
    if(logfd==INVALID_HANDLE_VALUE)ExitProcess(94);SetFilePointer(logfd,0,0,FILE_END);
    text("TOKEN_128_INTERLOCKED_512 failures ");hex(failures);text("\\n");
    text(failures?"V64 FINAL FAIL\\n":"V64 FINAL PASS\\n");FlushFileBuffers(logfd);CloseHandle(logfd);
'''
    source=source.replace(anchor,extra+anchor)
    src=R/'profile_workload_perf_v64.c';src.write_text(source);result=build(src,OUT/'profile.exe',['-luser32','-lgdi32','-ladvapi32','-lkernel32'])
    compiler=__import__('pathlib').Path(result['arguments'][0]);nm=compiler.with_name('i686-w64-mingw32-nm.exe')
    output=subprocess.run([str(nm),'--defined-only',str(OUT/'profile.exe')],capture_output=True,text=True,check=True,creationflags=0x08000000)
    address=next(int(line.split()[0],16) for line in output.stdout.splitlines() if line.split()[-1]=='_v63_phase')
    result.update(phase_VA=address,source_SHA256=sha(src),API_functions_via_GetProcAddress=True,no_compiler_Interlocked_intrinsic=True)
    (OUT/'build.json').write_text(json.dumps(result,indent=2));print('V64_PROFILE_PAYLOAD',hex(address),result['exe_sha256'])
if __name__=='__main__':main()
