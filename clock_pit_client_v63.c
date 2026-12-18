#include <windows.h>
#include <winsvc.h>
#define REQUEST CTL_CODE(FILE_DEVICE_UNKNOWN,0x800,METHOD_BUFFERED,FILE_READ_DATA)
typedef struct {DWORD c0,c1,c2,c3;LARGE_INTEGER q0,q1;} SAMPLE;
typedef struct {DWORD magic,count;LARGE_INTEGER frequency;SAMPLE sample[64];} RESULT;
static RESULT result;static HANDLE logfd;static char buffer[4096];static DWORD fill;
static void text(const char*s){DWORD w;while(*s){char c=*s++;buffer[fill++]=c;if(c=='\n'||fill==sizeof(buffer)){if(!WriteFile(logfd,buffer,fill,&w,0)||w!=fill)ExitProcess(99);fill=0;}}}
static void hex(DWORD x){char b[9];int i;for(i=7;i>=0;i--){b[i]="0123456789abcdef"[x&15];x>>=4;}b[8]=0;text(b);}
static void h64(ULONGLONG x){hex((DWORD)(x>>32));hex((DWORD)x);}
void WINAPI start(void){
    SC_HANDLE scm,service;HANDLE dev;SERVICE_STATUS status;SYSTEM_INFO info;DWORD got,i,valid=0,bad=0,skipped=0;
    char windows[260],driver[]="?:\\V63PIT.SYS",path[]="?:\\B63PIT.TXT";BOOL ok;
    if(!GetWindowsDirectoryA(windows,sizeof(windows))||windows[1]!=':')ExitProcess(97);driver[0]=path[0]=windows[0];
    logfd=CreateFileA(path,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(logfd==INVALID_HANDLE_VALUE)ExitProcess(98);
    text("V63 PIT CALIBRATION BEGIN\n");GetSystemInfo(&info);if(info.dwNumberOfProcessors!=1)ExitProcess(95);
    scm=OpenSCManagerA(0,0,SC_MANAGER_CREATE_SERVICE);if(!scm){text("SCM_ERROR ");hex(GetLastError());text("\n");ExitProcess(2);}
    service=CreateServiceA(scm,"V63Pit","V63 private PIT fixture",SERVICE_ALL_ACCESS,SERVICE_KERNEL_DRIVER,SERVICE_DEMAND_START,SERVICE_ERROR_IGNORE,driver,0,0,0,0,0);
    if(!service){text("CREATE_ERROR ");hex(GetLastError());text("\n");ExitProcess(3);}
    if(!StartServiceA(service,0,0)){text("START_ERROR ");hex(GetLastError());text("\n");DeleteService(service);ExitProcess(4);}
    dev=CreateFileA("\\\\.\\V63Pit",GENERIC_READ,0,0,OPEN_EXISTING,0,0);
    if(dev==INVALID_HANDLE_VALUE){text("OPEN_ERROR\n");ControlService(service,SERVICE_CONTROL_STOP,&status);DeleteService(service);ExitProcess(5);}
    ok=DeviceIoControl(dev,REQUEST,0,0,&result,sizeof(result),&got,0);CloseHandle(dev);
    if(!ok||got!=sizeof(result)||result.magic!=0x63335049||result.count!=64){text("QUERY_ERROR ");hex(GetLastError());text("\n");ControlService(service,SERVICE_CONTROL_STOP,&status);DeleteService(service);ExitProcess(6);}
    text("FREQUENCY ");h64((ULONGLONG)result.frequency.QuadPart);text("\n");
    for(i=0;i<64;i++){
        SAMPLE*s=&result.sample[i];ULONGLONG d=(ULONGLONG)(s->q1.QuadPart-s->q0.QuadPart);DWORD lo,hi;
        text("SAMPLE ");hex(i);text(" ");hex(s->c0);text(" ");hex(s->c1);text(" ");hex(s->c2);text(" ");hex(s->c3);text(" ");h64(d);text("\n");
        if(!(s->c0>=s->c1&&s->c1>=s->c2&&s->c2>=s->c3)){skipped++;continue;}
        lo=s->c1-s->c2;hi=s->c0-s->c3;if(d<lo||d>hi)bad++;else valid++;
    }
    ok=ControlService(service,SERVICE_CONTROL_STOP,&status);if(!ok)bad++;if(!DeleteService(service))bad++;CloseServiceHandle(service);CloseServiceHandle(scm);
    text("RESULT valid ");hex(valid);text(" skipped_rollover ");hex(skipped);text(" violations ");hex(bad);text("\n");
    text(valid>=32&&!bad?"V63 PIT CALIBRATION PASS\n":"V63 PIT CALIBRATION FAIL\n");FlushFileBuffers(logfd);CloseHandle(logfd);ExitProcess(valid>=32&&!bad?0:1);
}
