#include <windows.h>
static HANDLE logfd=INVALID_HANDLE_VALUE;
static char linebuf[2048];static DWORD linelen;
static void text(const char*s){DWORD w;while(*s){char c=*s++;linebuf[linelen++]=c;if(c=='\n'||linelen==sizeof(linebuf)){if(!WriteFile(logfd,linebuf,linelen,&w,0)||w!=linelen||!FlushFileBuffers(logfd))ExitProcess(99);linelen=0;}}}
static void hex(DWORD v){char b[9];int i;for(i=7;i>=0;i--){b[i]="0123456789abcdef"[v&15];v>>=4;}b[8]=0;text(b);}
void WINAPI start(void){
 char first[]="?:\\B62KR.EXE",second[]="?:\\B63PIT.EXE",logpath[]="?:\\B62WR.TXT",windows[260];char *paths[]={first,second};char command[80];STARTUPINFOA si;PROCESS_INFORMATION pi;DWORD n,j,code,wait;
 if(!GetWindowsDirectoryA(windows,sizeof(windows))||windows[1]!=':')ExitProcess(97);first[0]=second[0]=logpath[0]=windows[0];
 logfd=CreateFileA(logpath,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(logfd==INVALID_HANDLE_VALUE)ExitProcess(98);text("V62 LAUNCHER ENTERED system ");text(windows);text("\r\n");
 for(n=0;n<2;n++){
  BYTE *p=(BYTE*)&si;for(j=0;j<sizeof(si);j++)p[j]=0;p=(BYTE*)&pi;for(j=0;j<sizeof(pi);j++)p[j]=0;si.cb=sizeof(si);si.dwFlags=STARTF_USESHOWWINDOW;si.wShowWindow=SW_HIDE;lstrcpyA(command,paths[n]);
  text("LAUNCH ");text(paths[n]);text("\r\n");
  if(!CreateProcessA(0,command,0,0,FALSE,CREATE_NO_WINDOW|CREATE_SUSPENDED|HIGH_PRIORITY_CLASS,0,0,&si,&pi)){text("CREATE_FAILED ");hex(GetLastError());text("\r\n");continue;}
  if(!SetThreadPriority(pi.hThread,THREAD_PRIORITY_HIGHEST)){text("PRIORITY_ERROR\r\n");TerminateProcess(pi.hProcess,0x630bad);ExitProcess(71);}
  text("PRIORITY class ");hex(GetPriorityClass(pi.hProcess));text(" thread ");hex(GetThreadPriority(pi.hThread));text("\r\n");
  if(ResumeThread(pi.hThread)==0xffffffff)ExitProcess(72);
  wait=WaitForSingleObject(pi.hProcess,900000);text("PID ");hex(pi.dwProcessId);text(" WAIT ");hex(wait);
  if(wait!=WAIT_OBJECT_0){TerminateProcess(pi.hProcess,0x620bad);WaitForSingleObject(pi.hProcess,10000);}
  if(GetExitCodeProcess(pi.hProcess,&code)){text(" EXIT ");hex(code);}text("\r\n");CloseHandle(pi.hThread);CloseHandle(pi.hProcess);
 }
 text("V62 LAUNCHER COMPLETE\r\n");CloseHandle(logfd);ExitProcess(0);
}
