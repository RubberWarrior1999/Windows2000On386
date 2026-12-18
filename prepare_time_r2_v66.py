"""Diagnose native baseline thread failure; preserve R1 and prove callback ABI."""
from v66_common import *

def main():
    source=R/'native_time_probe_v66.c';original=source.read_text();text=original
    def replace(old,new):
        nonlocal text
        assert text.count(old)==1,old[:100];text=text.replace(old,new)
    helper=r'''
static volatile DWORD probe_entered;
static DWORD notify_suppressed;
static int contains(const char*a,const char*b){DWORD i,j;for(i=0;a[i];i++){for(j=0;b[j]&&a[i+j]==b[j];j++);if(!b[j])return 1;}return 0;}
static DWORD WINAPI probe_thread(void*p){(void)p;probe_entered=1;return 0x66;}
static void thread_context(HANDLE h){CONTEXT c;DWORD n=SuspendThread(h);line("SUSPEND_PREVIOUS",n);if(n==(DWORD)-1)return;c.ContextFlags=CONTEXT_FULL;if(GetThreadContext(h,&c)){text("THREAD_CONTEXT EIP ");hex(c.Eip);text(" ESP ");hex(c.Esp);text(" EBP ");hex(c.Ebp);text(" EAX ");hex(c.Eax);text(" ECX ");hex(c.Ecx);text(" EDX ");hex(c.Edx);text(" EBX ");hex(c.Ebx);text(" ESI ");hex(c.Esi);text(" EDI ");hex(c.Edi);text(" FLAGS ");hex(c.EFlags);text("\r\n");flush();}else failure("THREAD_CONTEXT_GET_FAILED");ResumeThread(h);}
static int thread_probe(const char*name){HANDLE h;DWORD a,status,code=0;probe_entered=0;a=GetTickCount();h=CreateThread(0,0,probe_thread,0,0,0);if(!h){failure("PROBE_CREATE_FAILED");return 0;}status=WaitForSingleObject(h,10000);GetExitCodeThread(h,&code);text("THREAD_PROBE ");text(name);text(" status ");hex(status);text(" exit ");hex(code);text(" entered ");hex(probe_entered);text(" elapsed_ms ");hex(GetTickCount()-a);text("\r\n");flush();if(status!=WAIT_OBJECT_0)thread_context(h);CloseHandle(h);return status==WAIT_OBJECT_0&&code==0x66&&probe_entered==1;}
'''
    replace('typedef struct {DWORD id,fails;} THREADCASE;',helper+'\ntypedef struct {DWORD id,fails;volatile DWORD completed;} THREADCASE;')
    replace('if(!equal(&value,&expected[index],sizeof(value)))t->fails++;}return 0;}','if(!equal(&value,&expected[index],sizeof(value)))t->fails++;t->completed=i+1;}return 0;}')
    start=text.index('static void concurrent_tests(void)');end=text.index('static void stepping_tests(void)',start)
    text=text[:start]+r'''static void concurrent_tests(void){DWORD v,i,status,a,single,code,joined;HANDLE h[4];for(v=0;v<2;v++){if(!patch(v)){failure("THREAD_PATCH_FAILED");return;}for(i=0;i<4;i++){threads[i].id=i;threads[i].fails=0;threads[i].completed=0;h[i]=CreateThread(0,0,thread_test,&threads[i],0,0);if(!h[i]){failure("THREAD_CREATE_FAILED");ExitProcess(11);}}a=GetTickCount();status=WaitForMultipleObjects(4,h,TRUE,5000);text("THREAD_WAIT_ALL variant ");hex(v);text(" status ");hex(status);text(" elapsed_ms ");hex(GetTickCount()-a);text("\r\n");flush();joined=1;
for(i=0;i<4;i++){single=WaitForSingleObject(h[i],5000);GetExitCodeThread(h[i],&code);text("THREAD_RESULT variant ");hex(v);text(" index ");hex(i);text(" wait ");hex(single);text(" exit ");hex(code);text(" completed ");hex(threads[i].completed);text(" failures ");hex(threads[i].fails);text("\r\n");flush();if(single!=WAIT_OBJECT_0){joined=0;thread_context(h[i]);}if(threads[i].fails||threads[i].completed!=512)failure("THREAD_VALUE_OR_PROGRESS_FAILED");}
if(!joined){failure("THREAD_JOIN_FAILED");ExitProcess(12);}for(i=0;i<4;i++)CloseHandle(h[i]);}line("CONCURRENT_API_CALLS",4096);}
''' +text[end:]
    replace('void WINAPI start(void){DWORD i;char actual[MAX_PATH];rootpath(logpath,"RTL66.TXT");','void WINAPI start(void){DWORD i;char actual[MAX_PATH];notify_suppressed=contains(GetCommandLineA(),"--notnotify");rootpath(logpath,notify_suppressed?"RTL66N2.TXT":"RTL66R2.TXT");')
    replace('module=LoadLibraryA(dllpath);','if(!thread_probe("HOST_BEFORE_ALIAS")){failure("HOST_THREAD_BASELINE_FAILED");ExitProcess(15);}module=LoadLibraryA(dllpath);')
    replace('line("SOURCE_TEXT_BIND_PASS",TEXT_BYTES);','line("SOURCE_TEXT_BIND_PASS",TEXT_BYTES);if(notify_suppressed){typedef BOOL(WINAPI*DISABLE)(HMODULE);DISABLE disable=(DISABLE)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"),"DisableThreadLibraryCalls");if(!disable||!disable(module)){failure("ALIAS_THREAD_CALLOUT_SUPPRESSION_FAILED");goto done;}line("PRIVATE_ALIAS_THREAD_CALLOUTS_SUPPRESSED",1);}if(!thread_probe("AFTER_ALIAS_BIND")){failure("ALIAS_THREAD_BASELINE_FAILED");ExitProcess(15);}')
    replace('cow_tests();if(failures)goto restore;concurrent_tests();','cow_tests();if(failures)goto restore;if(!thread_probe("AFTER_FAULT_COW")){failure("POST_FAULT_THREAD_BASELINE_FAILED");ExitProcess(15);}concurrent_tests();')
    target=R/'native_time_probe_r2_v66.c';assert not target.exists();target.write_text(text)
    save('Windows/native-Time-r2/change-plan.json',dict(previous_source_SHA256=sha(source),new_source_SHA256=sha(target),motivation='R1 original variant failed thread join after248serial pairs,12repaired faults andCOW passed. New native wait-status/progress/context and no-op probes isolate host/loader/callback failure.',compiled_callback_regression='Windows/native-Time/compiled-thread-regression.json',two_contexts=['Normal DLL thread notifications','Only private alias thread notifications suppressed, source EntryPoint0/imports0/TLS0; no static CRT'],suppression_reference='https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-disablethreadlibrarycalls',system_protection_disabled=False,new_SMT_proofs=0,production_admission=False))
    import build_native_time_v66 as B
    B.FOLDER=O/'Windows/native-Time-r2';B.SOURCE_C=target;B.build();B.abi();print('NativeR2 probes built; R1 evidence retained',flush=True)

if __name__=='__main__':main()
