#include <windows.h>
#include "ring3_fragments_v63.h"
typedef DWORD (__cdecl *FN)(DWORD,DWORD);
typedef struct {DWORD level,rep,order,slot,variant,n,seed,value,ms,flags;ULONGLONG qpc,cpu;} ROW;
static ROW rows[256];static DWORD used,failures;
static HANDLE logfd;static char buf[4096];static DWORD fill;
static void text(const char*s){DWORD w;while(*s){char c=*s++;buf[fill++]=c;if(c=='\n'||fill==sizeof(buf)){if(!WriteFile(logfd,buf,fill,&w,0)||w!=fill)ExitProcess(99);fill=0;}}}
static void hex(DWORD n){char b[9];int i;for(i=7;i>=0;i--){b[i]="0123456789abcdef"[n&15];n>>=4;}b[8]=0;text(b);}
static void h64(ULONGLONG n){hex((DWORD)(n>>32));hex((DWORD)n);}
static ULONGLONG ft(FILETIME f){return ((ULONGLONG)f.dwHighDateTime<<32)|f.dwLowDateTime;}
static ULONGLONG cpu(void){FILETIME c,e,k,u;if(!GetThreadTimes(GetCurrentThread(),&c,&e,&k,&u)){failures++;return 0;}return ft(k)+ft(u);}
static DWORD flags(void){DWORD f;__asm__ volatile("pushfl;popl %0":"=r"(f));return f;}
static BOOL equal(const BYTE*a,const BYTE*b,DWORD n){while(n--)if(*a++!=*b++)return FALSE;return TRUE;}
void WINAPI start(void){
    static const DWORD sizes[6]={64,256,1024,4096,16384,65536};
    static const DWORD seeds[3]={0,0x7fffffff,0xffffffff};
    static const BYTE order[3][4]={{0,1,1,0},{0,2,2,0},{2,0,0,2}};
    const BYTE *source[3]={code_A0,code_A1,code_B};FN fn[3];BYTE *pages;
    DWORD i,j,level,rep,o,s,ignored,checks[3],begin_ms,end_ms,value,seed;WORD cs;
    LARGE_INTEGER freq,a,b;ULONGLONG empty_min=(ULONGLONG)-1,empty_max=0,quantum_min=(ULONGLONG)-1,c0,c1;
    char windows[260],path[]="?:\\B63RG.TXT";BOOL locked=FALSE;
    for(i=0;i<sizeof(rows);i++)((BYTE*)rows)[i]=0;
    __asm__ volatile("mov %%cs,%0":"=r"(cs));if((cs&3)!=3)ExitProcess(96);
    if(!GetWindowsDirectoryA(windows,sizeof(windows))||windows[1]!=':')ExitProcess(97);path[0]=windows[0];
    if(!QueryPerformanceFrequency(&freq)||freq.QuadPart<=0)ExitProcess(95);
    pages=VirtualAlloc(0,3*4096,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);if(!pages)ExitProcess(94);
    for(i=0;i<3;i++){for(j=0;j<sizeof(code_A0);j++)pages[i*4096+256+j]=source[i][j];fn[i]=(FN)(pages+i*4096+256);}
    if(!VirtualProtect(pages,3*4096,PAGE_EXECUTE_READ,&ignored)||!FlushInstructionCache(GetCurrentProcess(),pages,3*4096))ExitProcess(93);
    locked=VirtualLock(pages,3*4096);if(!locked)failures++;
    /* Setup, residency, warmup and clock calibration precede every timed row. */
    for(i=0;i<3;i++)for(j=0;j<3;j++){checks[i]=fn[i](7,seeds[j]);if(i&&checks[i]!=fn[0](7,seeds[j]))failures++;}
    for(i=0;i<128;i++){
        ULONGLONG d;
        if(!QueryPerformanceCounter(&a)||!QueryPerformanceCounter(&b)||b.QuadPart<a.QuadPart)ExitProcess(92);
        d=(ULONGLONG)(b.QuadPart-a.QuadPart);if(d<empty_min)empty_min=d;if(d>empty_max)empty_max=d;if(d&&d<quantum_min)quantum_min=d;
    }
    for(level=0;level<6;level++){
        for(i=0;i<3;i++)checks[i]=fn[i](sizes[level]/4+1,0x80000001);
        if(checks[0]!=checks[1]||checks[0]!=checks[2])failures++;
        for(rep=0;rep<3;rep++)for(o=0;o<3;o++){
            seed=seeds[rep]^sizes[level];
            for(s=0;s<4;s++){
                ROW*r=&rows[used];DWORD variant=order[o][s];
                if(used>=256)ExitProcess(91);
                r->level=level;r->rep=rep;r->order=o;r->slot=s;r->variant=variant;r->n=sizes[level];r->seed=seed;
                r->flags=flags();c0=cpu();begin_ms=GetTickCount();
                if(!QueryPerformanceCounter(&a))ExitProcess(90);
                value=fn[variant](sizes[level],seed);
                if(!QueryPerformanceCounter(&b)||b.QuadPart<a.QuadPart)ExitProcess(89);
                end_ms=GetTickCount();c1=cpu();
                /* Result storage and validation are outside the QPC interval. */
                r->value=value;r->qpc=(ULONGLONG)(b.QuadPart-a.QuadPart);r->ms=end_ms-begin_ms;r->cpu=c1-c0;used++;
            }
            for(i=used-3;i<used;i++)if(rows[i].value!=rows[used-4].value)failures++;
        }
    }
    for(i=0;i<3;i++)if(!equal((BYTE*)fn[i],source[i],sizeof(code_A0)))failures++;
    /* No file is opened and no text is formatted until all measurements end. */
    logfd=CreateFileA(path,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(logfd==INVALID_HANDLE_VALUE)ExitProcess(88);
    text("V63 RING3 BEGIN\nCLOCK hz ");h64((ULONGLONG)freq.QuadPart);text(" empty_min ");h64(empty_min);text(" empty_max ");h64(empty_max);text(" minimum_positive_call_pair ");h64(quantum_min);text(" cs ");hex(cs);text(" locked ");hex(locked);text(" unroll 00000010\n");
    for(i=0;i<used;i++){
        ROW*r=&rows[i];text("ROW level ");hex(r->level);text(" rep ");hex(r->rep);text(" order ");hex(r->order);text(" slot ");hex(r->slot);text(" variant ");hex(r->variant);text(" n ");hex(r->n);text(" seed ");hex(r->seed);text(" value ");hex(r->value);text(" qpc ");h64(r->qpc);text(" cpu100 ");h64(r->cpu);text(" ms ");hex(r->ms);text(" flags ");hex(r->flags);text("\n");
    }
    text("DONE rows ");hex(used);text(" failures ");hex(failures);text("\n");
    text(failures?"V63 RING3 FAIL\n":"V63 RING3 PASS\n");FlushFileBuffers(logfd);CloseHandle(logfd);
    if(locked)VirtualUnlock(pages,3*4096);VirtualFree(pages,0,MEM_RELEASE);ExitProcess(failures?1:0);
}
