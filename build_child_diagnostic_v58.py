"""Isolated process/exit diagnostics; no arithmetic or kernel changes."""
import json
from build_checkpoint_probes_v58 import build
from investigate_boot_v58 import OUT
SOURCE=r'''#define WIN32_LEAN_AND_MEAN
#include <windows.h>
static HANDLE logfd;
static void out(const char*s){DWORD n=0,w;while(s[n])n++;WriteFile(logfd,s,n,&w,0);FlushFileBuffers(logfd);}
static void number(DWORD x){char b[16];DWORD n=0,i,w;do{b[n++]=(char)('0'+x%10);x/=10;}while(x);for(i=0;i<n/2;i++){char c=b[i];b[i]=b[n-1-i];b[n-1-i]=c;}WriteFile(logfd,b,n,&w,0);}
void WINAPI start(void){STARTUPINFOA si;PROCESS_INFORMATION pi;char line[512],buf[64];DWORD i,n,start,status,code=0,ok,error,got;HANDLE f;BYTE *p;
logfd=CreateFileA("C:\\B58CHD.TXT",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(logfd==INVALID_HANDLE_VALUE)ExitProcess(3);out("BEGIN CHILD DIAGNOSTIC\r\n");
p=(BYTE*)&si;for(i=0;i<sizeof(si);i++)p[i]=0;p=(BYTE*)&pi;for(i=0;i<sizeof(pi);i++)p[i]=0;si.cb=sizeof(si);si.dwFlags=STARTF_USESHOWWINDOW;si.wShowWindow=SW_HIDE;
n=GetSystemDirectoryA(line,400);if(!n||n>=400)ExitProcess(4);lstrcatA(line,"\\cmd.exe /c echo V58_CHILD_OK > C:\\B58CMD.TXT");start=GetTickCount();ok=CreateProcessA(0,line,0,0,FALSE,CREATE_NO_WINDOW,0,0,&si,&pi);error=GetLastError();out("CREATE_OK=");number(ok);out(" LAST_ERROR=");number(error);out("\r\n");if(!ok)ExitProcess(5);
for(i=0;i<60;i++){status=WaitForSingleObject(pi.hProcess,10000);ok=GetExitCodeProcess(pi.hProcess,&code);error=GetLastError();out("WAIT=");number(status);out(" EXIT_QUERY_OK=");number(ok);out(" EXIT_CODE=");number(code);out(" LAST_ERROR=");number(error);out(" ELAPSED_MS=");number(GetTickCount()-start);out("\r\n");if(status!=WAIT_TIMEOUT)break;}
f=CreateFileA("C:\\B58CMD.TXT",GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,0,OPEN_EXISTING,0,0);if(f!=INVALID_HANDLE_VALUE){got=0;ReadFile(f,buf,63,&got,0);buf[got]=0;out("CHILD_OUTPUT=");out(buf);CloseHandle(f);}else{out("NO_CHILD_OUTPUT ERROR=");number(GetLastError());out("\r\n");}
out(status==WAIT_OBJECT_0&&ok&&code==0?"END CHILD DIAGNOSTIC PROCESS PASS\r\n":"END CHILD DIAGNOSTIC NOT_PASS\r\n");CloseHandle(pi.hThread);CloseHandle(pi.hProcess);CloseHandle(logfd);ExitProcess(0);}
'''
def main():
    folder=OUT/'child-diagnostic';folder.mkdir(exist_ok=False);c=folder/'probe.c';c.write_text(SOURCE);r=build(c,folder/'probe.exe',['-lkernel32']);(folder/'manifest.json').write_text(json.dumps(r,indent=2));print('CHILD DIAGNOSTIC BUILT',flush=True)
if __name__=='__main__':main()
