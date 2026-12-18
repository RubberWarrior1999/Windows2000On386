#include <windows.h>
#include "consumer_fragments_v65.h"

/* Fixed source-qualified records, independent of the suspect text channel. */
volatile DWORD v66_phase[16];
DWORD v66_rows[48][32];
static BYTE input[16384],readback[16384];
static BYTE legacy[4096];static DWORD legacy_used;
static DWORD failures;
static char drive;
static BYTE *code,*object,*datum;
typedef void* (WINAPI *CONSUMER)(void*);
static CONSUMER consume;
enum {ID,MODE,FORM,REC_SIZE,BLOCKS,FLAGS,CALLS,REQUESTED,WRITTEN,WRITE_ERRORS,USER_CHANGES,
      IMMEDIATE_BAD,REOPEN_BAD,FLUSHED_BAD,AFTER_DRIVER_BAD,FIRST_BAD_OFFSET,
      FIRST_EXPECTED,FIRST_ACTUAL,LAST_ERROR,LAST_INPUT_CRC,LAST_RETURN_CRC,
      COMPLETED,READ_ERRORS,RESERVED23,RESERVED24,RESERVED25,RESERVED26,RESERVED27,
      RESERVED28,RESERVED29,RESERVED30,RECORD_CRC};

static DWORD fnv(const BYTE*p,DWORD n){DWORD x=2166136261u;while(n--)x=(x^*p++)*16777619u;return x;}
static void put(BYTE*p,DWORD n){*(DWORD*)p=n;}
static void bytes(BYTE*d,const BYTE*s,DWORD n){while(n--)*d++=*s++;}
static DWORD mix(DWORD n){n^=n<<13;n^=n>>17;n^=n<<5;return n;}
static char digit(DWORD n){return "0123456789ABCDEF"[n&15];}
static void hex8(BYTE*p,DWORD n){DWORD i;for(i=0;i<8;i++)p[i]=digit(n>>(28-4*i));}
static void name(char*p,DWORD id,DWORD text){DWORD i;p[0]=drive;p[1]=':';p[2]='\\';p[3]='B';p[4]=p[5]='6';for(i=0;i<4;i++)p[6+i]=digit(id>>(12-4*i));p[10]='.';p[11]=text?'T':'B';p[12]=text?'X':'I';p[13]=text?'T':'N';p[14]=0;}

static void pattern(BYTE*p,DWORD local,DWORD seq,DWORD n,DWORD text){
    DWORD i,v,crc;
    for(i=0;i<n;i++){v=mix((local+1)*0x9e3779b9u+seq*n+i+0x660066u);p[i]=text?(BYTE)('A'+v%26):(BYTE)(v>>24);if(text&&(i&63)==63)p[i]='\n';}
    if(text){bytes(p,(const BYTE*)"W66:",4);hex8(p+4,local);hex8(p+12,seq);crc=fnv(p+32,n-32);hex8(p+20,crc);p[28]=':';p[29]='O';p[30]='K';p[31]='\n';}
    else{put(p,0x6636494f);put(p+4,local);put(p+8,seq);put(p+12,fnv(p+16,n-16));}
}

static void write_call(HANDLE file,const BYTE*p,DWORD n,DWORD*r){
    DWORD done=0,before=fnv(p,n),after;BOOL ok;
    r[CALLS]++;r[REQUESTED]+=n;ok=WriteFile(file,p,n,&done,0);after=fnv(p,n);
    r[WRITTEN]+=done;if(!ok||done!=n){r[WRITE_ERRORS]++;r[LAST_ERROR]=GetLastError();failures++;}
    if(before!=after){r[USER_CHANGES]++;failures++;}
}

/* Identical byte accumulation/line flushing rule to the earlier harness. */
static void legacy_text(HANDLE file,const BYTE*p,DWORD n,DWORD*r){
    DWORD i;for(i=0;i<n;i++){legacy[legacy_used++]=p[i];if(legacy_used==4096||legacy[legacy_used-1]=='\n'){write_call(file,legacy,legacy_used,r);legacy_used=0;}}
}

static DWORD compare(DWORD*r,DWORD local,DWORD seq,DWORD n,DWORD text,DWORD got){
    DWORD i,bad=0;pattern(input,local,seq,n,text);
    for(i=0;i<n;i++)if(i>=got||input[i]!=readback[i]){bad++;if(r[FIRST_BAD_OFFSET]==0xffffffffu){r[FIRST_BAD_OFFSET]=seq*n+i;r[FIRST_EXPECTED]=input[i];r[FIRST_ACTUAL]=i<got?readback[i]:0xffffffffu;}}
    return bad;
}

static DWORD verify_open(HANDLE file,DWORD*r,DWORD local){
    DWORD seq,got,bad=0,n=r[REC_SIZE];
    if(SetFilePointer(file,0,0,FILE_BEGIN)==INVALID_SET_FILE_POINTER){r[READ_ERRORS]++;r[LAST_ERROR]=GetLastError();return 1;}
    for(seq=0;seq<r[BLOCKS];seq++){
        got=0;if(!ReadFile(file,readback,n,&got,0)){r[READ_ERRORS]++;r[LAST_ERROR]=GetLastError();}
        bad+=compare(r,local,seq,n,r[FORM],got);
    }
    got=0;if(!ReadFile(file,readback,1,&got,0)||got!=0)bad++;
    if(GetFileSize(file,0)!=n*r[BLOCKS])bad++;
    return bad;
}

static void choose(DWORD mode){
    DWORD ignored;if(!mode)return;
    if(!VirtualProtect(code+0xd000,4096,PAGE_READWRITE,&ignored))ExitProcess(91);
    bytes(code+0xd56a,mode==2?window_B:window_A,6);
    if(!VirtualProtect(code+0xd000,4096,PAGE_EXECUTE_READ,&ignored)||!FlushInstructionCache(GetCurrentProcess(),code+0xd56a,6))ExitProcess(92);
}

static void work(DWORD mode){DWORD i;if(!mode)return;for(i=0;i<16;i++)if(consume(object)!=datum){failures++;v66_phase[15]++;}}

static BOOL sector_read(HANDLE file,DWORD sector,DWORD n,BYTE*p){
    LONG high=0;DWORD got=0,position=sector*512;
    if(SetFilePointer(file,(LONG)position,&high,FILE_BEGIN)==INVALID_SET_FILE_POINTER&&GetLastError()!=NO_ERROR)return FALSE;
    return ReadFile(file,p,n,&got,0)&&got==n;
}

/* Read-only volume data path; no raw-sector writes, locking or dismounting. */
static void volume_check(DWORD output_column,BOOL flush_first){
    char volume[]="\\\\.\\?:";HANDLE file;BYTE*scratch;BYTE*fat;BYTE*root;DWORD i,id,spc,res,nf,spf,entries,root_sectors,data_sector,got,offset,c,size,limit,bad,at,seq,within,take;BYTE expected_name[11];
    volume[4]=drive;file=CreateFileA(volume,GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,0,OPEN_EXISTING,FILE_FLAG_NO_BUFFERING,0);
    if(file==INVALID_HANDLE_VALUE){DWORD error=GetLastError();for(id=0;id<48;id++)v66_rows[id][24]=error;return;}
    scratch=VirtualAlloc(0,65536,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);fat=VirtualAlloc(0,131072,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);root=VirtualAlloc(0,65536,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
    if(!scratch||!fat||!root){failures++;goto finish;}
    if(flush_first){BOOL ok=FlushFileBuffers(file);DWORD error=ok?0:GetLastError();for(id=0;id<48;id++){v66_rows[id][25]=ok;v66_rows[id][24]=error;}}
    if(!sector_read(file,0,512,scratch)){failures++;goto finish;}
    if(*(WORD*)(scratch+11)!=512){failures++;goto finish;}
    spc=scratch[13];res=*(WORD*)(scratch+14);nf=scratch[16];entries=*(WORD*)(scratch+17);spf=*(WORD*)(scratch+22);
    if(!spc||spc>128||!spf||spf*512>131072||entries*32>65536){failures++;goto finish;}
    root_sectors=(entries*32+511)/512;data_sector=res+nf*spf+root_sectors;
    if(!sector_read(file,res,spf*512,fat)||!sector_read(file,res+nf*spf,root_sectors*512,root)){failures++;goto finish;}
    for(id=0;id<48;id++){
        DWORD*r=v66_rows[id];char path[16];name(path,id,r[FORM]);
        for(i=0;i<11;i++)expected_name[i]=' ';for(i=0;i<7;i++)expected_name[i]=path[3+i];for(i=0;i<3;i++)expected_name[8+i]=path[11+i];
        offset=0xffffffffu;for(i=0;i<entries;i++){for(at=0;at<11&&root[i*32+at]==expected_name[at];at++);if(at==11){offset=i*32;break;}}
        bad=0;if(offset==0xffffffffu){r[output_column]=0xffffffffu;continue;}
        c=*(WORD*)(root+offset+26);size=*(DWORD*)(root+offset+28);limit=r[REC_SIZE]*r[BLOCKS];
        if(size!=limit)bad++;got=0;
        while(got<limit&&c>=2&&c<0xfff8){
            if(c*2+2>spf*512||!sector_read(file,data_sector+(c-2)*spc,spc*512,scratch)){bad++;break;}
            take=limit-got;if(take>spc*512)take=spc*512;
            for(at=0;at<take;){seq=(got+at)/r[REC_SIZE];within=(got+at)%r[REC_SIZE];pattern(input,id%16,seq,r[REC_SIZE],r[FORM]);
                i=r[REC_SIZE]-within;if(i>take-at)i=take-at;
                while(i--){if(input[within++]!=scratch[at++])bad++;}
            }
            got+=take;c=*(WORD*)(fat+c*2);
        }
        if(got!=limit)bad++;r[output_column]=bad;
    }
finish:
    if(scratch)VirtualFree(scratch,0,MEM_RELEASE);if(fat)VirtualFree(fat,0,MEM_RELEASE);if(root)VirtualFree(root,0,MEM_RELEASE);CloseHandle(file);
}

static void one(DWORD id,DWORD mode,DWORD form,DWORD level,DWORD through){
    static const DWORD sizes[4]={64,512,4096,16384},blocks[4]={320,48,8,2};
    DWORD*r=v66_rows[id],seq,got,n=sizes[level],local=id%16,before;HANDLE file;char path[16];
    name(path,id,form);r[ID]=id;r[MODE]=mode;r[FORM]=form;r[REC_SIZE]=n;r[BLOCKS]=blocks[level];r[FLAGS]=through?FILE_FLAG_WRITE_THROUGH:0;r[FIRST_BAD_OFFSET]=0xffffffffu;
    file=CreateFileA(path,GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL|r[FLAGS],0);
    if(file==INVALID_HANDLE_VALUE){r[LAST_ERROR]=GetLastError();r[WRITE_ERRORS]++;failures++;return;}
    legacy_used=0;
    for(seq=0;seq<r[BLOCKS];seq++){
        pattern(input,local,seq,n,form);before=fnv(input,n);r[LAST_INPUT_CRC]=before;work(mode);
        if(form)legacy_text(file,input,n,r);else write_call(file,input,n,r);
        if(legacy_used){write_call(file,legacy,legacy_used,r);legacy_used=0;}
        r[LAST_RETURN_CRC]=fnv(input,n);if(r[LAST_RETURN_CRC]!=before){r[USER_CHANGES]++;failures++;}
        if(SetFilePointer(file,seq*n,0,FILE_BEGIN)==INVALID_SET_FILE_POINTER){r[READ_ERRORS]++;failures++;}
        got=0;if(!ReadFile(file,readback,n,&got,0)){r[READ_ERRORS]++;r[LAST_ERROR]=GetLastError();failures++;}
        r[IMMEDIATE_BAD]+=compare(r,local,seq,n,form,got);
    }
    if(!CloseHandle(file)){r[WRITE_ERRORS]++;failures++;}
    file=CreateFileA(path,GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ,0,OPEN_EXISTING,0,0);
    if(file==INVALID_HANDLE_VALUE){r[READ_ERRORS]++;r[LAST_ERROR]=GetLastError();failures++;return;}
    r[REOPEN_BAD]=verify_open(file,r,local);
    if(!FlushFileBuffers(file)){r[WRITE_ERRORS]++;r[LAST_ERROR]=GetLastError();failures++;}
    r[FLUSHED_BAD]=verify_open(file,r,local);CloseHandle(file);
    if(r[IMMEDIATE_BAD]||r[REOPEN_BAD]||r[FLUSHED_BAD])failures++;
    r[COMPLETED]=1;r[RECORD_CRC]=fnv((const BYTE*)r,31*4);
    v66_phase[8]=id+1;
}

__attribute__((noinline)) static void checkpoint(DWORD phase){
    v66_phase[7]=failures;v66_phase[1]=phase;
    __asm__ volatile(".globl _v66_checkpoint_ready\n_v66_checkpoint_ready:":::"memory");
    Sleep(90000);
}

static DWORD pit_child(void){
    STARTUPINFOA si;PROCESS_INFORMATION pi;char path[]="?:\\B66PIT.EXE";DWORD i,exitcode=0;
    path[0]=drive;for(i=0;i<sizeof(si);i++)((BYTE*)&si)[i]=0;for(i=0;i<sizeof(pi);i++)((BYTE*)&pi)[i]=0;
    si.cb=sizeof(si);si.dwFlags=STARTF_USESHOWWINDOW;si.wShowWindow=SW_HIDE;
    if(!CreateProcessA(0,path,0,0,FALSE,CREATE_NO_WINDOW,0,0,&si,&pi))return GetLastError();
    if(WaitForSingleObject(pi.hProcess,120000)!=WAIT_OBJECT_0){TerminateProcess(pi.hProcess,0x66bad);exitcode=0x66bad;}
    else if(!GetExitCodeProcess(pi.hProcess,&exitcode))exitcode=GetLastError();
    CloseHandle(pi.hThread);CloseHandle(pi.hProcess);return exitcode;
}

void WINAPI start(void){
    DWORD mode,form,level,through,id=0,ignored;char windows[260],path[16];FILETIME c,e,k,u;HANDLE file;
    GetWindowsDirectoryA(windows,260);drive=windows[0];SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX|SEM_NOOPENFILEERRORBOX);
    code=VirtualAlloc((void*)0x42000000,0x20000,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
    object=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,64);datum=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,128);
    if(code!=(BYTE*)0x42000000||!object||!datum)ExitProcess(93);
    bytes(code+0xd55c,function_A,sizeof(function_A));bytes(code+0x13577,cold_A,sizeof(cold_A));
    put(code+0x1200,(DWORD)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"),"InterlockedIncrement"));
    put(code+0xd566,(DWORD)code+0x1200);put(object+20,(DWORD)datum);consume=(CONSUMER)(code+0xd55c);
    if(!VirtualProtect(code+0xd000,4096,PAGE_EXECUTE_READ,&ignored)||!VirtualProtect(code+0x13000,4096,PAGE_EXECUTE_READ,&ignored)||!FlushInstructionCache(GetCurrentProcess(),code,0x20000))ExitProcess(94);
    v66_phase[0]=0x66a0d00d;v66_phase[1]=1;v66_phase[2]=GetCurrentProcessId();v66_phase[3]=GetCurrentThreadId();
    __asm__ volatile("movl %%fs:0x18,%0":"=r"(v66_phase[4]));GetProcessTimes(GetCurrentProcess(),&c,&e,&k,&u);v66_phase[5]=c.dwLowDateTime;v66_phase[6]=c.dwHighDateTime;
    v66_phase[10]=VirtualLock((void*)v66_phase,sizeof(v66_phase))&&VirtualLock(v66_rows,sizeof(v66_rows));
    for(mode=0;mode<3;mode++){choose(mode);put(object+12,0);for(form=0;form<2;form++)for(level=0;level<4;level++)for(through=0;through<2;through++)one(id++,mode,form,level,through);}
    volume_check(26,FALSE);volume_check(27,TRUE);
    for(id=0;id<48;id++)v66_rows[id][RECORD_CRC]=fnv((const BYTE*)v66_rows[id],31*4);
    checkpoint(2);v66_phase[9]=pit_child();if(v66_phase[9])failures++;
    for(id=0;id<48;id++){
        DWORD*r=v66_rows[id];name(path,id,r[FORM]);file=CreateFileA(path,GENERIC_READ,FILE_SHARE_READ,0,OPEN_EXISTING,0,0);
        if(file==INVALID_HANDLE_VALUE){r[READ_ERRORS]++;r[LAST_ERROR]=GetLastError();failures++;continue;}
        r[AFTER_DRIVER_BAD]=verify_open(file,r,id%16);if(r[AFTER_DRIVER_BAD])failures++;
        CloseHandle(file);r[RECORD_CRC]=fnv((const BYTE*)r,31*4);
    }
    volume_check(28,FALSE);volume_check(29,TRUE);
    for(id=0;id<48;id++)v66_rows[id][RECORD_CRC]=fnv((const BYTE*)v66_rows[id],31*4);
    checkpoint(3);for(;;)Sleep(1000);
}
