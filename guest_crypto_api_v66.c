#include <windows.h>
#include <wincrypt.h>
#include "certificate_bytes_v66.h"

volatile DWORD v66_phase[16];
DWORD v66_rows[48][32];
static DWORD failures;
static HMODULE crypto;
static PCCERT_CONTEXT shared_context;
static DWORD active_variant;
static DWORD fnv(const BYTE*p,DWORD n){DWORD x=2166136261u;while(n--)x=(x^*p++)*16777619u;return x;}
static void __attribute__((noinline)) checkpoint(DWORD phase){
    DWORD i;for(i=0;i<48;i++){v66_rows[i][0]=i;v66_rows[i][31]=fnv((BYTE*)v66_rows[i],124);}
    v66_phase[7]=failures;v66_phase[1]=phase;
    __asm__ volatile(".globl _v66_checkpoint_ready\n_v66_checkpoint_ready:":::"memory");Sleep(15000);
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
    DWORD id=(DWORD)argument,i;DWORD*r=v66_rows[3+active_variant*8+id];r[1]=3;r[4]=GetCurrentThreadId();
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
        threads[i]=CreateThread(0,0,worker,(void*)i,0,&id);
        if(!threads[i]){failures++;ExitProcess(96);}
    }
    if(WaitForMultipleObjects(4,threads,TRUE,300000)!=WAIT_OBJECT_0){failures++;ExitProcess(97);}
    for(i=0;i<4;i++){if(!GetExitCodeThread(threads[i],&code)||code)failures++;CloseHandle(threads[i]);}
    if(!exact(shared_context)||!CertFreeCertificateContext(shared_context))failures++;shared_context=0;
}
/* The remaining native event, reboot and shutdown functions are appended by
 * prepare_crypto_api_v66.py from the already executed persistence probe. */
