/* Disposable process-local image COW experiment; never writes KERNEL32.DLL. */
#include <windows.h>
#include <tlhelp32.h>
typedef struct FRAME {struct FRAME *previous;void *handler;} FRAME;
static HANDLE logfd=INVALID_HANDLE_VALUE;static DWORD failures,hits,phase;static BYTE *site;static BYTE first;
static const BYTE original[8]={0x83,0xe6,0x03,0xf7,0xde,0x83,0xe6,0x03};
static const BYTE alternative[8]={0xf7,0xde,0x81,0xe6,0x03,0x00,0x00,0x00};
static char resource_path[]="?:\\B62RES.EXE",parent_log[]="?:\\B62KR.TXT",child_log[]="?:\\B62KRCH.TXT";
static char linebuf[2048];static DWORD linelen;
static void text(const char *s){DWORD w;while(*s){char c=*s++;linebuf[linelen++]=c;if(c=='\n'||linelen==sizeof(linebuf)){if(!WriteFile(logfd,linebuf,linelen,&w,0)||w!=linelen||!FlushFileBuffers(logfd))ExitProcess(99);linelen=0;}}}
static void hex(DWORD v);
static void error(const char *where){DWORD code=GetLastError();failures++;text("ERROR ");text(where);text(" phase ");hex(phase);text(" code ");hex(code);text("\r\n");}
static void hex(DWORD v){char b[9];int i;for(i=7;i>=0;i--){b[i]="0123456789abcdef"[v&15];v>>=4;}b[8]=0;text(b);}
static void zero(void *p,DWORD n){BYTE *b=p;while(n--)*b++=0;}
static BOOL equal(const BYTE *a,const BYTE *b,DWORD n){while(n--)if(*a++!=*b++)return FALSE;return TRUE;}
static int __cdecl handler(EXCEPTION_RECORD *r,void *frame,CONTEXT *c,void *dispatcher){
 (void)frame;(void)dispatcher;
 if(r->ExceptionCode!=EXCEPTION_BREAKPOINT||r->ExceptionAddress!=(void*)site)return 1;
 hits++;*site=first;FlushInstructionCache(GetCurrentProcess(),site,8);c->Eip=(DWORD)site;return 0;
}
static BOOL single_thread(void){
 HANDLE h=CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD,0);THREADENTRY32 t;DWORD count=0;
 if(h==INVALID_HANDLE_VALUE)return FALSE;zero(&t,sizeof(t));t.dwSize=sizeof(t);
 if(Thread32First(h,&t))do{if(t.th32OwnerProcessID==GetCurrentProcessId())count++;t.dwSize=sizeof(t);}while(Thread32Next(h,&t));
 CloseHandle(h);return count==1;
}
static BOOL check_resource(HMODULE m,LPCSTR name,const BYTE *want,DWORD n){
 HRSRC r=FindResourceExA(m,MAKEINTRESOURCEA(10),name,0x409);HGLOBAL data;BYTE *bytes;
 if(!r||SizeofResource(m,r)!=n)return FALSE;data=LoadResource(m,r);bytes=data?(BYTE*)LockResource(data):0;return bytes&&equal(bytes,want,n);
}
static void resources(const char *self){
 DWORD n,j;BYTE a[64],b[128];HANDLE update;HMODULE m;BOOL ok;
 for(n=0;n<8;n++){
  for(j=0;j<sizeof(a);j++)a[j]=(BYTE)(j*17+n);for(j=0;j<sizeof(b);j++)b[j]=(BYTE)(j^n^0xa5);
  if(!CopyFileA(self,resource_path,FALSE)){error("COPY");continue;}
  update=BeginUpdateResourceA(resource_path,TRUE);if(!update){error("BEGIN_UPDATE");continue;}
  ok=UpdateResourceA(update,MAKEINTRESOURCEA(10),MAKEINTRESOURCEA(101),0x409,a,n+1);
  ok=UpdateResourceA(update,MAKEINTRESOURCEA(10),"V62_Name",0x409,b,n*7+1)&&ok;
  if(!EndUpdateResourceA(update,!ok)||!ok){error("UPDATE_OR_END");continue;}
  m=LoadLibraryExA(resource_path,0,LOAD_LIBRARY_AS_DATAFILE);
  if(!m){error("LOAD_RESOURCE_FILE");continue;}if(!check_resource(m,MAKEINTRESOURCEA(101),a,n+1)||!check_resource(m,"V62_Name",b,n*7+1))error("RESOURCE_CONTENT");
  FreeLibrary(m);
 }
 text("RESOURCE phase ");hex(phase);text(" first-site-hits ");hex(hits);text(" failures ");hex(failures);text("\r\n");
}
static void child_test(const char *self){
 STARTUPINFOA si;PROCESS_INFORMATION pi;char cmd[600];DWORD code;zero(&si,sizeof(si));zero(&pi,sizeof(pi));si.cb=sizeof(si);si.dwFlags=STARTF_USESHOWWINDOW;si.wShowWindow=SW_HIDE;
 lstrcpyA(cmd,"\"");lstrcatA(cmd,self);lstrcatA(cmd,"\" -child");
 if(!CreateProcessA(0,cmd,0,0,FALSE,CREATE_NO_WINDOW,0,0,&si,&pi)){failures++;return;}
 if(WaitForSingleObject(pi.hProcess,120000)!=WAIT_OBJECT_0||!GetExitCodeProcess(pi.hProcess,&code)||code)failures++;
 CloseHandle(pi.hThread);CloseHandle(pi.hProcess);text("CHILD_COW completed failures ");hex(failures);text("\r\n");
}
void WINAPI start(void){
 BYTE *kernel=(BYTE*)GetModuleHandleA("KERNEL32.DLL");char self[500],windows[260],*line=GetCommandLineA();DWORD i,old,ignored,child=0;FRAME frame;
 if(!GetWindowsDirectoryA(windows,sizeof(windows))||windows[1]!=':')ExitProcess(97);resource_path[0]=parent_log[0]=child_log[0]=windows[0];
 site=kernel+0x36371;
 for(i=0;line[i];i++)if(line[i]=='-'&&line[i+1]=='c'&&line[i+2]=='h'){child=1;break;}
 if(child){logfd=CreateFileA(child_log,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(logfd==INVALID_HANDLE_VALUE)ExitProcess(98);i=equal(site,original,8);text(i?"CHILD ORIGINAL BYTES PASS\r\n":"CHILD ORIGINAL BYTES FAIL\r\n");CloseHandle(logfd);ExitProcess(i?0:1);}
 logfd=CreateFileA(parent_log,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(logfd==INVALID_HANDLE_VALUE)ExitProcess(98);text("V62 KERNEL32 PRIVATE COW PILOT BEGIN\r\n");
 if(!GetModuleFileNameA(0,self,sizeof(self))||!equal(site,original,8)||!single_thread()){text("SOURCE_OR_THREAD_CONTRACT_FAILED\r\n");ExitProcess(2);}
 text("SOURCE_WINDOW MATCH site ");hex((DWORD)site);text("\r\n");
 if(!VirtualProtect(site,8,PAGE_EXECUTE_READWRITE,&old)){text("PROTECTION_FAILED\r\n");ExitProcess(3);}
 for(phase=0;phase<3;phase++){
  const BYTE *body=phase==1?alternative:original;
  if(!single_thread()){failures++;break;}for(i=0;i<8;i++)site[i]=body[i];FlushInstructionCache(GetCurrentProcess(),site,8);
  if(phase==1)child_test(self);
  first=body[0];hits=0;*site=0xcc;FlushInstructionCache(GetCurrentProcess(),site,8);
  __asm__ volatile("movl %%fs:0,%0":"=r"(frame.previous));frame.handler=(void*)handler;__asm__ volatile("movl %0,%%fs:0"::"r"(&frame):"memory");
  resources(self);
  __asm__ volatile("movl %0,%%fs:0"::"r"(frame.previous):"memory");
  if(!hits){failures++;text("CANDIDATE_NOT_OBSERVED\r\n");*site=first;FlushInstructionCache(GetCurrentProcess(),site,8);}
  if(!equal(site,body,8)){failures++;text("CODE_OBSERVER_MISMATCH\r\n");}
 }
 for(i=0;i<8;i++)site[i]=original[i];FlushInstructionCache(GetCurrentProcess(),site,8);if(!VirtualProtect(site,8,old,&ignored))failures++;
 text("RESTORED original bytes ");hex(equal(site,original,8));text(" failures ");hex(failures);text("\r\n");
 text(failures?"V62 KERNEL32 PILOT FAIL\r\n":"V62 KERNEL32 PILOT PASS\r\n");CloseHandle(logfd);ExitProcess(failures?1:0);
}
