#define WIN32_LEAN_AND_MEAN
#include <windows.h>
static HANDLE child_logfd;
static void child_out(const char*s){DWORD n=0,w;while(s[n])n++;WriteFile(child_logfd,s,n,&w,0);FlushFileBuffers(child_logfd);}
static void child_number(DWORD x){char b[16];DWORD n=0,i,w;do{b[n++]=(char)('0'+x%10);x/=10;}while(x);for(i=0;i<n/2;i++){char c=b[i];b[i]=b[n-1-i];b[n-1-i]=c;}WriteFile(child_logfd,b,n,&w,0);}
static void child_case(DWORD mode){STARTUPINFOA si;PROCESS_INFORMATION pi;char line[512],buf[64],win[260],logpath[]="C:\\B58DRV.TXT",resultpath[]="C:\\B58CMD.TXT",stdpath[]="C:\\B58STD.TXT";DWORD i,n,start,status,code=0,ok,error,got;HANDLE f,input=0,output=0;SECURITY_ATTRIBUTES sa;BYTE *p;
if(GetWindowsDirectoryA(win,260)<3)ExitProcess(4);logpath[0]=resultpath[0]=stdpath[0]=win[0];child_logfd=CreateFileA(logpath,GENERIC_WRITE,FILE_SHARE_READ,0,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(child_logfd==INVALID_HANDLE_VALUE)ExitProcess(3);SetFilePointer(child_logfd,0,0,FILE_END);child_out("BEGIN CHILD DIAGNOSTIC MODE=");child_number(mode);child_out("\r\n");
child_out("WINDOWS_DIR=");child_out(win);child_out(" LOGICAL_DRIVES=");child_number(GetLogicalDrives());child_out("\r\n");p=(BYTE*)&si;for(i=0;i<sizeof(si);i++)p[i]=0;p=(BYTE*)&pi;for(i=0;i<sizeof(pi);i++)p[i]=0;si.cb=sizeof(si);si.dwFlags=STARTF_USESHOWWINDOW;si.wShowWindow=SW_HIDE;
if(mode){sa.nLength=sizeof(sa);sa.lpSecurityDescriptor=0;sa.bInheritHandle=TRUE;input=CreateFileA("NUL",GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,&sa,OPEN_EXISTING,0,0);output=CreateFileA(stdpath,GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,&sa,CREATE_ALWAYS,0,0);si.dwFlags|=STARTF_USESTDHANDLES;si.hStdInput=input;si.hStdOutput=output;si.hStdError=output;}
n=GetSystemDirectoryA(line,400);if(!n||n>=400)ExitProcess(4);lstrcatA(line,"\\cmd.exe /c echo V58_CHILD_OK > ");lstrcatA(line,resultpath);start=GetTickCount();ok=CreateProcessA(0,line,0,0,mode?TRUE:FALSE,CREATE_NO_WINDOW,0,0,&si,&pi);error=GetLastError();child_out("CREATE_OK=");child_number(ok);child_out(" LAST_ERROR=");child_number(error);child_out("\r\n");if(!ok)ExitProcess(5);
for(i=0;i<12;i++){status=WaitForSingleObject(pi.hProcess,10000);ok=GetExitCodeProcess(pi.hProcess,&code);error=GetLastError();child_out("WAIT=");child_number(status);child_out(" EXIT_QUERY_OK=");child_number(ok);child_out(" EXIT_CODE=");child_number(code);child_out(" LAST_ERROR=");child_number(error);child_out(" ELAPSED_MS=");child_number(GetTickCount()-start);child_out("\r\n");if(status!=WAIT_TIMEOUT)break;}
f=CreateFileA(resultpath,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,0,OPEN_EXISTING,0,0);if(f!=INVALID_HANDLE_VALUE){got=0;ReadFile(f,buf,63,&got,0);buf[got]=0;child_out("CHILD_OUTPUT=");child_out(buf);CloseHandle(f);}else{child_out("NO_CHILD_OUTPUT ERROR=");child_number(GetLastError());child_out("\r\n");}
child_out(status==WAIT_OBJECT_0&&ok&&code==0?"END CHILD DIAGNOSTIC PROCESS PASS\r\n":"END CHILD DIAGNOSTIC NOT_PASS\r\n");CloseHandle(pi.hThread);CloseHandle(pi.hProcess);if(mode){CloseHandle(input);CloseHandle(output);}CloseHandle(child_logfd);return;}

static void child_all(void){child_case(0);child_case(1);}

void WINAPI start(void){child_all();ExitProcess(0);}
