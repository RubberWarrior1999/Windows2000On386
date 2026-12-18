/* Reuse the exact independent byte pattern and reader, never rewrite test data. */
#include <windows.h>
static void short_checkpoint_sleep(DWORD ms){Sleep(ms==90000?15000:ms);}
#define Sleep short_checkpoint_sleep
#define start unused_io_diagnostic_entry
#include "guest_storage_integrity_v66.c"
#undef start
#undef Sleep

static BYTE event_buffer[65536];
static void event_records(DWORD *stop,DWORD *boot){
    HANDLE log;DWORD read,needed,offset,passes;EVENTLOGRECORD *record;
    *stop=*boot=0;log=OpenEventLogA(0,"System");if(!log){failures++;return;}
    for(passes=0;passes<8;passes++){
        if(!ReadEventLogA(log,EVENTLOG_SEQUENTIAL_READ|EVENTLOG_BACKWARDS_READ,0,event_buffer,sizeof(event_buffer),&read,&needed))break;
        for(offset=0;offset+sizeof(EVENTLOGRECORD)<=read;offset+=record->Length){
            record=(EVENTLOGRECORD*)(event_buffer+offset);
            if(record->Length<sizeof(EVENTLOGRECORD)||offset+record->Length>read){failures++;break;}
            if((record->EventID&65535)==6006&&record->RecordNumber>*stop)*stop=record->RecordNumber;
            if((record->EventID&65535)==6005&&record->RecordNumber>*boot)*boot=record->RecordNumber;
        }
        if(*stop&&*boot)break;
    }
    CloseEventLog(log);
}

static BOOL shutdown_privilege(void){
    HANDLE token;TOKEN_PRIVILEGES privilege;BOOL ok;
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_ADJUST_PRIVILEGES|TOKEN_QUERY,&token))return FALSE;
    privilege.PrivilegeCount=1;
    if(!LookupPrivilegeValueA(0,"SeShutdownPrivilege",&privilege.Privileges[0].Luid)){CloseHandle(token);return FALSE;}
    privilege.Privileges[0].Attributes=SE_PRIVILEGE_ENABLED;SetLastError(NO_ERROR);
    ok=AdjustTokenPrivileges(token,FALSE,&privilege,0,0,0)&&GetLastError()==NO_ERROR;CloseHandle(token);return ok;
}

void WINAPI start(void){
    DWORD id,mode,form,level,through,n,got,marker[16],stop,boot;char windows[260],path[16],marker_path[]="?:\\B66RBT.BIN";
    static const DWORD sizes[4]={64,512,4096,16384},blocks[4]={320,48,8,2};
    HANDLE file;BOOL previous=FALSE,can_reboot=TRUE;FILETIME c,e,k,u;
    GetWindowsDirectoryA(windows,260);drive=windows[0];marker_path[0]=drive;
    SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX|SEM_NOOPENFILEERRORBOX);
    v66_phase[0]=0x66a0d00d;v66_phase[1]=1;v66_phase[2]=GetCurrentProcessId();v66_phase[3]=GetCurrentThreadId();
    __asm__ volatile("movl %%fs:0x18,%0":"=r"(v66_phase[4]));GetProcessTimes(GetCurrentProcess(),&c,&e,&k,&u);v66_phase[5]=c.dwLowDateTime;v66_phase[6]=c.dwHighDateTime;
    v66_phase[10]=VirtualLock((void*)v66_phase,sizeof(v66_phase))&&VirtualLock(v66_rows,sizeof(v66_rows));
    event_records(&stop,&boot);
    for(n=0;n<16;n++)marker[n]=0;
    file=CreateFileA(marker_path,GENERIC_READ,FILE_SHARE_READ,0,OPEN_EXISTING,0,0);
    if(file!=INVALID_HANDLE_VALUE){
        got=0;previous=ReadFile(file,marker,sizeof(marker),&got,0)&&got==sizeof(marker)&&marker[0]==0x66c1ea01&&marker[15]==fnv((BYTE*)marker,60);CloseHandle(file);
        if(!previous){failures++;v66_phase[15]=0x66bad001;}
    }
    v66_phase[11]=stop;v66_phase[12]=boot;v66_phase[13]=marker[1];v66_phase[14]=marker[2];
    /* Check ordered events after the second workload, allowing EventLog startup to finish. */
    if(!previous){DWORD ignored;
    code=VirtualAlloc((void*)0x42000000,0x20000,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
    object=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,64);datum=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,128);
    if(code!=(BYTE*)0x42000000||!object||!datum)ExitProcess(93);
    bytes(code+0xd55c,function_A,sizeof(function_A));bytes(code+0x13577,cold_A,sizeof(cold_A));
    put(code+0x1200,(DWORD)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"),"InterlockedIncrement"));
    put(code+0xd566,(DWORD)code+0x1200);put(object+20,(DWORD)datum);consume=(CONSUMER)(code+0xd55c);
    if(!VirtualProtect(code+0xd000,4096,PAGE_EXECUTE_READ,&ignored)||!VirtualProtect(code+0x13000,4096,PAGE_EXECUTE_READ,&ignored)||!FlushInstructionCache(GetCurrentProcess(),code,0x20000))ExitProcess(94);
    }
    id=0;
    for(mode=0;mode<3;mode++)for(form=0;form<2;form++)for(level=0;level<4;level++)for(through=0;through<2;through++){
        if(!previous){one(id++,mode,form,level,through);}else{
        DWORD*r=v66_rows[id];r[ID]=id;r[MODE]=mode;r[FORM]=form;r[REC_SIZE]=sizes[level];r[BLOCKS]=blocks[level];r[FLAGS]=through?FILE_FLAG_WRITE_THROUGH:0;r[FIRST_BAD_OFFSET]=0xffffffffu;
        name(path,id,form);file=CreateFileA(path,GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ,0,OPEN_EXISTING,0,0);
        if(file==INVALID_HANDLE_VALUE){r[READ_ERRORS]++;r[LAST_ERROR]=GetLastError();failures++;}
        else{r[REOPEN_BAD]=verify_open(file,r,id%16);if(!FlushFileBuffers(file)){r[WRITE_ERRORS]++;failures++;}r[FLUSHED_BAD]=verify_open(file,r,id%16);CloseHandle(file);if(r[REOPEN_BAD]||r[FLUSHED_BAD])failures++;}
        r[COMPLETED]=1;r[RECORD_CRC]=fnv((BYTE*)r,124);v66_phase[8]=++id;
    }
    }
    volume_check(26,FALSE);volume_check(27,TRUE);
    for(id=0;id<48;id++)v66_rows[id][RECORD_CRC]=fnv((BYTE*)v66_rows[id],124);
    if(previous){
        event_records(&stop,&boot);v66_phase[11]=stop;v66_phase[12]=boot;
        if(stop>marker[1]&&boot>stop)v66_phase[15]=1;else failures++;
        checkpoint(3);
        if(shutdown_privilege()&&ExitWindowsEx(EWX_SHUTDOWN,0))ExitProcess(0);
        v66_phase[9]=GetLastError();failures++;checkpoint(5);for(;;)Sleep(1000);
    }
    marker[0]=0x66c1ea01;marker[1]=stop;marker[2]=boot;marker[15]=fnv((BYTE*)marker,60);
    file=CreateFileA(marker_path,GENERIC_READ|GENERIC_WRITE,0,0,CREATE_NEW,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_WRITE_THROUGH,0);
    if(file==INVALID_HANDLE_VALUE){failures++;can_reboot=FALSE;v66_phase[15]=0x66bad002;}
    else{got=0;if(!WriteFile(file,marker,sizeof(marker),&got,0)||got!=sizeof(marker)||!FlushFileBuffers(file)){failures++;can_reboot=FALSE;v66_phase[15]=0x66bad003;}CloseHandle(file);}
    if(!shutdown_privilege()){failures++;can_reboot=FALSE;v66_phase[15]=0x66bad004;}
    checkpoint(2);
    if(can_reboot&&ExitWindowsEx(EWX_REBOOT,0))ExitProcess(0);
    v66_phase[9]=GetLastError();v66_phase[15]=0x66bad005;for(;;)Sleep(1000);
}
