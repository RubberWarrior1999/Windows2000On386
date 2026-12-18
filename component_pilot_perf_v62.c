/* Private, process-local copied-function differential test. No DLL replacement. */
#include <windows.h>
static HANDLE logfd=INVALID_HANDLE_VALUE;static DWORD failures,checks,faults;static BYTE *repair;
static DWORD fault_state[2][10],fault_variant;
typedef struct FRAME {struct FRAME *previous;void *handler;} FRAME;
typedef struct SNAP {DWORD r[9];} SNAP;
static char linebuf[2048];static DWORD linelen;
static void text(const char *s){DWORD w;while(*s){char c=*s++;linebuf[linelen++]=c;if(c=='\n'||linelen==sizeof(linebuf)){if(!WriteFile(logfd,linebuf,linelen,&w,0)||w!=linelen||!FlushFileBuffers(logfd))ExitProcess(99);linelen=0;}}}
static void hex(DWORD v){char b[9];int i;for(i=7;i>=0;i--){b[i]="0123456789abcdef"[v&15];v>>=4;}b[8]=0;text(b);}
static void zero(void *p,DWORD n){BYTE *b=p;while(n--)*b++=0;}
__attribute__((naked)) static void WINAPI invoke(void *fn,void *sd,void *out,DWORD *len,SNAP *snap){
 __asm__ volatile("pushfl;pushal;pushl 52(%esp);pushl 52(%esp);pushl 52(%esp);"
 "movl $0x12345678,%eax;movl $0x891abcde,%ecx;movl $0x76543210,%edx;movl $0xdeadbeef,%ebx;"
 "movl $0x23456789,%ebp;movl $0x87654321,%esi;movl $0x3456789a,%edi;pushl $0xad7;popfl;"
 "call *52(%esp);pushfl;pushal;movl 92(%esp),%edi;movl %esp,%esi;movl $9,%ecx;cld;rep movsl;"
 "popal;popfl;popal;popfl;ret $20");
}
static int __cdecl handler(EXCEPTION_RECORD *r,void *frame,CONTEXT *c,void *dispatch){
 DWORD old,*d=fault_state[fault_variant];(void)frame;(void)dispatch;
 if((r->ExceptionCode!=EXCEPTION_ACCESS_VIOLATION&&r->ExceptionCode!=STATUS_GUARD_PAGE_VIOLATION)||r->NumberParameters<2||r->ExceptionInformation[1]!=(ULONG_PTR)(repair+2))return 1;
 faults++;d[0]=c->Eax;d[1]=c->Ebx;d[2]=c->Ecx;d[3]=c->Edx;d[4]=c->Esi;d[5]=c->Edi;d[6]=c->Ebp;d[7]=c->Esp;d[8]=c->EFlags;d[9]=(DWORD)r->ExceptionInformation[0];
 if(!VirtualProtect(repair,4096,PAGE_READWRITE,&old))return 1;return 0;
}
void WINAPI start(void){
 static const BYTE expected[]={0x8b,0x44,0x24,0x04,0x66,0x8b,0x48,0x02,0x66,0x81,0xe1,0x00,0x80,0x66,0x81,0xe9,0x00,0x80,0x66,0xf7,0xd9,0x1b,0xc9,0x41,0x84,0xc9,0x74,0x07,0xb8,0xe7,0x00,0x00,0xc0,0xeb,0x0e,0xff,0x74,0x24,0x0c,0xff,0x74,0x24,0x0c,0x50,0xe8,0xb9,0xfe,0xff,0xff,0xc2,0x0c,0x00};
 BYTE *native,*code,*sd;BYTE out[128],baseline[128];
 SNAP state[2];DWORD lengths[2],i,j,n,mode,variant,len,old,control,began;FRAME frame;char windows[260],logpath[]="?:\\B62SD.TXT";
 if(!GetWindowsDirectoryA(windows,sizeof(windows))||windows[1]!=':')ExitProcess(97);logpath[0]=windows[0];
 logfd=CreateFileA(logpath,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(logfd==INVALID_HANDLE_VALUE)ExitProcess(98);
 text("V62 NTDLL COPIED FUNCTION COMPONENT BEGIN\r\n");
 native=(BYTE*)GetProcAddress(GetModuleHandleA("NTDLL.DLL"),"RtlAbsoluteToSelfRelativeSD");text("EXPORT_RESOLVED\r\n");
 code=(BYTE*)VirtualAlloc(0,8192,MEM_RESERVE|MEM_COMMIT,PAGE_EXECUTE_READWRITE);sd=(BYTE*)VirtualAlloc(0,4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);text("ALLOCATIONS_RETURNED\r\n");
 if(!native||!code||!sd){text("ALLOCATION_OR_EXPORT_FAILED\r\n");ExitProcess(2);}
 for(i=0;i<sizeof(expected);i++)if(native[i]!=expected[i]){text("SOURCE_BYTES_MISMATCH\r\n");ExitProcess(3);}
 text("SOURCE_FUNCTION_BYTES_MATCH native ");hex((DWORD)native);text("\r\n");
 for(i=0;i<52;i++)code[i]=expected[i];for(i=0,j=0;i<52;i++)if(i<18||i>=21)code[4096+j++]=expected[i];
 /* The only external PC-relative field is the CALL; internal rel8 edges move together. */
 *(DWORD*)(code+45)=(DWORD)(native - 0x1608e + 0x15f78)-(DWORD)(code+49);
 *(DWORD*)(code+4096+42)=(DWORD)(native - 0x1608e + 0x15f78)-(DWORD)(code+4096+46);
 FlushInstructionCache(GetCurrentProcess(),code,8192);VirtualProtect(code,8192,PAGE_EXECUTE_READ,&old);
 began=GetTickCount();
 for(mode=0;mode<3;mode++)for(n=0;n<64;n++){
  control=(n&31)|((n&32)?0x8000:0);zero(sd,4096);sd[0]=1;*(WORD*)(sd+2)=(WORD)control;
  for(variant=0;variant<2;variant++){
   fault_variant=variant;repair=sd;len=sizeof(out);zero(out,sizeof(out));
   if(mode)VirtualProtect(sd,4096,mode==1?PAGE_NOACCESS:(PAGE_READWRITE|PAGE_GUARD),&old);
   __asm__ volatile("movl %%fs:0,%0":"=r"(frame.previous));frame.handler=(void*)handler;__asm__ volatile("movl %0,%%fs:0"::"r"(&frame):"memory");
   invoke(code+4096*variant,sd,out,&len,&state[variant]);
   __asm__ volatile("movl %0,%%fs:0"::"r"(frame.previous):"memory");lengths[variant]=len;
   if(!variant)for(i=0;i<sizeof(out);i++)baseline[i]=out[i];
   else{for(i=0;i<sizeof(out);i++)if(baseline[i]!=out[i])failures++;for(i=0;i<9;i++)if(state[0].r[i]!=state[1].r[i])failures++;if(lengths[0]!=lengths[1])failures++;}
  }
  if(mode)for(i=0;i<10;i++)if(fault_state[0][i]!=fault_state[1][i])failures++;
  checks++;if((checks&31)==0){text("CHECKPOINT ");hex(checks);text(" failures ");hex(failures);text("\r\n");}
 }
 text("COMPONENT checks ");hex(checks);text(" faults ");hex(faults);text(" failures ");hex(failures);text(" elapsed_ms ");hex(GetTickCount()-began);text("\r\n");
 text(failures?"V62 COMPONENT FAIL\r\n":"V62 COMPONENT PASS\r\n");CloseHandle(logfd);ExitProcess(failures?1:0);
}
