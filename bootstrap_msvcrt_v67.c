/* Small native launcher: make CreateProcess failures observable independently
 * of the much larger consumer and its primary DLL imports. */
#include <windows.h>
static DWORD fnv(const BYTE*p,DWORD n){DWORD x=2166136261u;while(n--)x=(x^*p++)*16777619u;return x;}
void WINAPI start(void){
    DWORD record[32],i,n,got,kind=0,done;char windows[260],path[]="?:\\B67MSVC.EXE",log[]="?:\\B67L000.BIN";
    STARTUPINFOA si;PROCESS_INFORMATION pi;BYTE*p;HANDLE file;FILETIME c,e,k,u;
    for(i=0;i<32;i++)record[i]=0;p=(BYTE*)&si;for(i=0;i<sizeof(si);i++)p[i]=0;p=(BYTE*)&pi;for(i=0;i<sizeof(pi);i++)p[i]=0;
    GetWindowsDirectoryA(windows,260);path[0]=log[0]=windows[0];si.cb=sizeof(si);si.dwFlags=STARTF_USESHOWWINDOW;si.wShowWindow=SW_HIDE;
    record[0]=0x67b00701;record[1]=sizeof(record);record[2]=GetCurrentProcessId();record[18]=windows[0];
    SetLastError(0);record[10]=GetBinaryTypeA(path,&kind);record[11]=kind;record[12]=GetLastError();
    SetLastError(0);record[3]=CreateProcessA(path,0,0,0,FALSE,CREATE_NO_WINDOW,0,0,&si,&pi);record[4]=GetLastError();
    if(record[3]){
        record[5]=pi.dwProcessId;record[6]=pi.dwThreadId;record[7]=WaitForSingleObject(pi.hProcess,30000);
        record[8]=GetExitCodeProcess(pi.hProcess,&record[9]);
        if(GetProcessTimes(pi.hProcess,&c,&e,&k,&u)){record[14]=c.dwLowDateTime;record[15]=c.dwHighDateTime;record[16]=e.dwLowDateTime;record[17]=e.dwHighDateTime;}
        CloseHandle(pi.hThread);CloseHandle(pi.hProcess);
    }
    record[31]=fnv((BYTE*)record,124);
    for(n=0;n<10;n++){
        log[9]='0'+n;file=CreateFileA(log,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_NEW,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_WRITE_THROUGH,0);
        if(file==INVALID_HANDLE_VALUE)continue;
        done=0;WriteFile(file,record,sizeof(record),&done,0);FlushFileBuffers(file);CloseHandle(file);break;
    }
    ExitProcess(0);
}
