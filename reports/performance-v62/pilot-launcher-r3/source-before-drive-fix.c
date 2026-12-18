#include <windows.h>
static HANDLE logfd=INVALID_HANDLE_VALUE;
static void text(const char*s){DWORD n=0,w;while(s[n])n++;WriteFile(logfd,s,n,&w,0);FlushFileBuffers(logfd);}
static void hex(DWORD v){char b[9];int i;for(i=7;i>=0;i--){b[i]="0123456789abcdef"[v&15];v>>=4;}b[8]=0;text(b);}
void WINAPI start(void){
 char *paths[]={"C:\\B62ND.EXE","C:\\B62SD.EXE","C:\\B62KR.EXE"};char command[80];STARTUPINFOA si;PROCESS_INFORMATION pi;DWORD n,j,code,wait;
 logfd=CreateFileA("C:\\B62WR.TXT",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);text("V62 LAUNCHER ENTERED\r\n");
 for(n=0;n<3;n++){
  BYTE *p=(BYTE*)&si;for(j=0;j<sizeof(si);j++)p[j]=0;p=(BYTE*)&pi;for(j=0;j<sizeof(pi);j++)p[j]=0;si.cb=sizeof(si);si.dwFlags=STARTF_USESHOWWINDOW;si.wShowWindow=SW_HIDE;lstrcpyA(command,paths[n]);
  text("LAUNCH ");text(paths[n]);text("\r\n");
  if(!CreateProcessA(0,command,0,0,FALSE,CREATE_NO_WINDOW,0,0,&si,&pi)){text("CREATE_FAILED ");hex(GetLastError());text("\r\n");continue;}
  wait=WaitForSingleObject(pi.hProcess,180000);text("PID ");hex(pi.dwProcessId);text(" WAIT ");hex(wait);
  if(wait!=WAIT_OBJECT_0){TerminateProcess(pi.hProcess,0x620bad);WaitForSingleObject(pi.hProcess,10000);}
  if(GetExitCodeProcess(pi.hProcess,&code)){text(" EXIT ");hex(code);}text("\r\n");CloseHandle(pi.hThread);CloseHandle(pi.hProcess);
 }
 text("V62 LAUNCHER COMPLETE\r\n");CloseHandle(logfd);ExitProcess(0);
}
