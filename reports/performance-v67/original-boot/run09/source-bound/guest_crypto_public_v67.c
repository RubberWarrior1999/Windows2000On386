#include <windows.h>
#include <wincrypt.h>
#include "certificate_bytes_v66.h"

volatile DWORD v66_phase[16];
volatile DWORD v67_ready[4];
DWORD v66_rows[48][32];
extern DWORD v67_crypto_timing[48][32];
static DWORD failures;
static HMODULE crypto;
static PCCERT_CONTEXT shared_context;
static DWORD active_variant;
static DWORD fnv(const BYTE*p,DWORD n){DWORD x=2166136261u;while(n--)x=(x^*p++)*16777619u;return x;}
static void __attribute__((noinline)) checkpoint(DWORD phase){
    DWORD i;for(i=0;i<48;i++){v66_rows[i][0]=i;v66_rows[i][31]=fnv((BYTE*)v66_rows[i],124);}for(i=0;i<48;i++){v67_crypto_timing[i][0]=i;v67_crypto_timing[i][31]=fnv((BYTE*)v67_crypto_timing[i],124);}
    v66_phase[7]=failures;v66_phase[1]=phase;
    __asm__ volatile(".globl _v66_checkpoint_ready\n_v66_checkpoint_ready:":::"memory");v67_ready[0]=0x67c0ffee;v67_ready[1]++;v67_ready[2]=phase;v67_ready[3]=1;Sleep(90000);v67_ready[3]=0;
}
static BOOL exact(PCCERT_CONTEXT context){
    DWORD i;if(!context||!context->pCertInfo||context->cbCertEncoded!=sizeof(certificate_bytes))return FALSE;
    for(i=0;i<sizeof(certificate_bytes);i++)if(context->pbCertEncoded[i]!=certificate_bytes[i])return FALSE;
    return TRUE;
}
static BOOL template(DWORD variant){
    static const BYTE old[6]={0x8d,0x46,0x0c,0x50,0xff,0xd7};
    static const BYTE replacement[6]={0x8d,0x4e,0x0c,0xf0,0xff,0x01};
    BYTE*p=(BYTE*)crypto+0xd56a;DWORD protect,i;const BYTE*expected=active_variant?replacement:old;
    for(i=0;i<6;i++)if(p[i]!=expected[i])return FALSE;
    if(!VirtualProtect(p,6,PAGE_EXECUTE_READWRITE,&protect))return FALSE;
    for(i=0;i<6;i++)p[i]=variant?replacement[i]:old[i];
    if(!VirtualProtect(p,6,protect,&protect)||!FlushInstructionCache(GetCurrentProcess(),p,6))return FALSE;
    active_variant=variant;for(i=0;i<6;i++)if(p[i]!=(variant?replacement[i]:old[i]))return FALSE;
    return TRUE;
}
static void contexts(DWORD variant){
    DWORD i;DWORD*r=v66_rows[1+variant*8];r[1]=1;
    for(i=0;i<32;i++){
        PCCERT_CONTEXT a=CertCreateCertificateContext(X509_ASN_ENCODING,certificate_bytes,sizeof(certificate_bytes)),b;
        if(!exact(a)){r[3]++;if(a)CertFreeCertificateContext(a);continue;}
        b=CertDuplicateCertificateContext(a);
        if(b!=a||!exact(b))r[3]++;
        if(!CertFreeCertificateContext(a))r[3]++;
        if(!exact(b))r[3]++;
        if(b&&!CertFreeCertificateContext(b))r[3]++;r[2]++;
    }
    {BYTE invalid=0;PCCERT_CONTEXT bad;SetLastError(0);
     bad=CertCreateCertificateContext(X509_ASN_ENCODING,&invalid,1);r[4]=GetLastError();
     if(bad||!r[4])r[3]++;if(bad)CertFreeCertificateContext(bad);}
    if(CertDuplicateCertificateContext(0)!=0)r[3]++;
    failures+=r[3];
}
static void stores(DWORD variant){
    DWORD i;DWORD*r=v66_rows[2+variant*8];r[1]=2;
    for(i=0;i<16;i++){
        HCERTSTORE store=CertOpenStore(CERT_STORE_PROV_MEMORY,0,0,CERT_STORE_CREATE_NEW_FLAG,0),duplicate;
        PCCERT_CONTEXT source=0,added=0,held=0,enumerated=0;
        if(!store){r[3]++;continue;}
        source=CertCreateCertificateContext(X509_ASN_ENCODING,certificate_bytes,sizeof(certificate_bytes));
        if(!source||!CertAddCertificateContextToStore(store,source,CERT_STORE_ADD_ALWAYS,&added)||!exact(added)){r[3]++;goto done;}
        if(!CertFreeCertificateContext(source))r[3]++;source=0;
        held=CertDuplicateCertificateContext(added);if(held!=added||!exact(held))r[3]++;
        enumerated=CertEnumCertificatesInStore(store,0);if(!exact(enumerated))r[3]++;
        if(enumerated){if(!CertFreeCertificateContext(enumerated))r[3]++;enumerated=0;}
        duplicate=CertDuplicateStore(store);if(duplicate!=store){r[3]++;if(duplicate)CertCloseStore(duplicate,0);}
        else if(!CertCloseStore(duplicate,0))r[3]++;
        if(!CertDeleteCertificateFromStore(added))r[3]++;added=0;
        if(!exact(held))r[3]++;
        enumerated=CertEnumCertificatesInStore(store,0);if(enumerated){r[3]++;CertFreeCertificateContext(enumerated);}
        if(held&&!CertFreeCertificateContext(held))r[3]++;held=0;r[2]++;
done:
        if(source)CertFreeCertificateContext(source);if(added)CertFreeCertificateContext(added);if(held)CertFreeCertificateContext(held);
        if(!CertCloseStore(store,CERT_CLOSE_STORE_CHECK_FLAG)){r[3]++;r[5]=GetLastError();}
    }
    failures+=r[3];
}
static DWORD WINAPI worker(void*argument){
    DWORD id=(DWORD)argument,i;DWORD*r=v66_rows[3+active_variant*8+id];r[1]=3;r[4]=GetCurrentThreadId();{DWORD sp,limit;__asm__ volatile("movl %%esp,%0;movl %%fs:8,%1":"=r"(sp),"=r"(limit));r[20]=sp-limit;r[21]=limit;if(sp<limit||sp-limit<4096){r[3]++;return r[3];}}
    for(i=0;i<256;i++){
        PCCERT_CONTEXT duplicate=CertDuplicateCertificateContext(shared_context);
        if(duplicate!=shared_context||!exact(duplicate))r[3]++;
        if(duplicate&&!CertFreeCertificateContext(duplicate))r[3]++;r[2]++;
    }
    return r[3];
}
static void concurrency(void){
    HANDLE threads[4];DWORD i,id,code;
    shared_context=CertCreateCertificateContext(X509_ASN_ENCODING,certificate_bytes,sizeof(certificate_bytes));
    if(!exact(shared_context)){failures++;return;}
    for(i=0;i<4;i++){
        threads[i]=CreateThread(0,65536,worker,(void*)i,0,&id);
        if(!threads[i]){failures++;ExitProcess(96);}
    }
    {DWORD wait;SetLastError(0);wait=WaitForMultipleObjects(4,threads,TRUE,300000);v66_rows[0][20+active_variant]=wait;v66_rows[0][22+active_variant]=GetLastError();if(wait-WAIT_OBJECT_0>=4){failures++;checkpoint(3);ExitProcess(97);}}
    for(i=0;i<4;i++){if(WaitForSingleObject(threads[i],5000)!=WAIT_OBJECT_0||!GetExitCodeThread(threads[i],&code)||code)failures++;CloseHandle(threads[i]);}
    if(!exact(shared_context)||!CertFreeCertificateContext(shared_context))failures++;shared_context=0;
}
/* The remaining native event, reboot and shutdown functions are appended by
 * prepare_crypto_api_v66.py from the already executed persistence probe. */
#include "crypto_recovery_v67.h"
#include "crypto_historical_repairs_v67.h"
#include "crypto_api_timing_v67.h"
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

static DWORD boot_marker[16],boot_second,boot_can_reboot;
static char boot_marker_path[]="?:\\B67CRBT.BIN";
static void boot_state(char drive){
    HANDLE file;DWORD got,stop,boot;
    boot_marker_path[0]=drive;event_records(&stop,&boot);v66_phase[11]=stop;v66_phase[12]=boot;
    file=CreateFileA(boot_marker_path,GENERIC_READ,FILE_SHARE_READ,0,OPEN_EXISTING,0,0);
    if(file!=INVALID_HANDLE_VALUE){
        got=0;boot_second=ReadFile(file,boot_marker,sizeof(boot_marker),&got,0)&&got==sizeof(boot_marker)&&boot_marker[0]==0x67c1ea06&&boot_marker[15]==fnv((BYTE*)boot_marker,60);CloseHandle(file);
        if(!boot_second){failures++;checkpoint(3);for(;;)Sleep(1000);}
        v66_phase[13]=boot_marker[1];v66_phase[14]=boot_marker[2];
        /* EventLog startup is checked after the complete second workload. */
    }else{
        if(GetLastError()!=ERROR_FILE_NOT_FOUND){failures++;checkpoint(3);for(;;)Sleep(1000);}
        boot_marker[0]=0x67c1ea06;boot_marker[1]=stop;boot_marker[2]=boot;
    }
}
static BOOL boot_stamp(void){
    DWORD done=0;HANDLE file;BOOL ok;
    boot_marker[15]=fnv((BYTE*)boot_marker,60);
    file=CreateFileA(boot_marker_path,GENERIC_READ|GENERIC_WRITE,0,0,CREATE_NEW,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_WRITE_THROUGH,0);
    if(file==INVALID_HANDLE_VALUE)return FALSE;
    ok=WriteFile(file,boot_marker,sizeof(boot_marker),&done,0)&&done==sizeof(boot_marker)&&FlushFileBuffers(file);CloseHandle(file);
    return ok&&shutdown_privilege();
}

void WINAPI start(void){
    char windows[260];DWORD variant;FILETIME c,e,k,u;
    SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX|SEM_NOOPENFILEERRORBOX);
    v66_phase[0]=0x66a0d00d;v66_phase[1]=1;v66_phase[2]=GetCurrentProcessId();v66_phase[3]=GetCurrentThreadId();
    __asm__ volatile("movl %%fs:0x18,%0":"=r"(v66_phase[4]));
    GetProcessTimes(GetCurrentProcess(),&c,&e,&k,&u);v66_phase[5]=c.dwLowDateTime;v66_phase[6]=c.dwHighDateTime;
    v66_phase[10]=VirtualLock((void*)v66_phase,sizeof(v66_phase))&&VirtualLock(v66_rows,sizeof(v66_rows));
    if(!VirtualLock((void*)v67_ready,sizeof(v67_ready)))failures++;
    {BYTE*base=(BYTE*)GetModuleHandleA(0);IMAGE_DOS_HEADER*d=(IMAGE_DOS_HEADER*)base;IMAGE_NT_HEADERS32*n=(IMAGE_NT_HEADERS32*)(base+d->e_lfanew);IMAGE_SECTION_HEADER*s=IMAGE_FIRST_SECTION(n);DWORD j;for(j=0;j<n->FileHeader.NumberOfSections;j++)if((s[j].Characteristics&IMAGE_SCN_CNT_CODE)||(s[j].Name[0]=='.'&&s[j].Name[1]=='r'))if(!VirtualLock(base+s[j].VirtualAddress,s[j].Misc.VirtualSize))failures++;}
    {DWORD sp,limit;__asm__ volatile("movl %%esp,%0;movl %%fs:8,%1":"=r"(sp),"=r"(limit));v66_rows[0][24]=sp-limit;v66_rows[0][25]=limit;if(sp<limit||sp-limit<4096)failures++;}
    GetWindowsDirectoryA(windows,260);boot_state(windows[0]);crypto=GetModuleHandleA("crypt32.dll");
    v66_rows[0][2]=(DWORD)crypto;v66_rows[0][4]=0x7c740000;v66_rows[0][5]=(DWORD)crypto+0xd56a;
    if((DWORD)crypto!=0x7c740000){failures++;checkpoint(3);ExitProcess(95);}
    for(variant=0;variant<2;variant++){
        if(!template(variant)){failures++;checkpoint(3);ExitProcess(94);}
        v66_rows[0][10+variant]=fnv((BYTE*)crypto+0xd56a,6);
        contexts(variant);stores(variant);concurrency();crypto_parent_lifetime(variant);crypto_retry_cases(variant);crypto_historical_repairs(variant);crypto_debug_case(variant);
        if(!variant)checkpoint(2);
    }
    crypto_public_timing();checkpoint(6);
    if(!boot_second){boot_can_reboot=boot_stamp();if(!boot_can_reboot)failures++;checkpoint(4);}
    else{
        DWORD stop,boot;event_records(&stop,&boot);v66_phase[11]=stop;v66_phase[12]=boot;
        if(stop>boot_marker[1]&&boot>stop)v66_phase[15]=1;else failures++;
        checkpoint(3);
    }
    if(!template(0))failures++;
    if(shutdown_privilege()&&ExitWindowsEx(boot_second?EWX_SHUTDOWN:EWX_REBOOT,0))ExitProcess(0);
    v66_phase[9]=GetLastError();failures++;checkpoint(5);for(;;)Sleep(1000);
}
