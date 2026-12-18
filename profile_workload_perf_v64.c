#include <windows.h>
#include <winnt.h>
volatile DWORD v63_phase[8];
static HANDLE logfd;static char buffer[4096];static DWORD fill,failures;
static void text(const char*s){DWORD w;while(*s){char c=*s++;buffer[fill++]=c;if(c=='\n'||fill==sizeof(buffer)){if(!WriteFile(logfd,buffer,fill,&w,0)||w!=fill)ExitProcess(99);fill=0;}}}
static void hex(DWORD n){char b[9];int i;for(i=7;i>=0;i--){b[i]="0123456789abcdef"[n&15];n>>=4;}b[8]=0;text(b);}
static BOOL equal(BYTE*a,BYTE*b,DWORD n){while(n--)if(*a++!=*b++)return FALSE;return TRUE;}
static void zero(void*p,DWORD n){BYTE*b=p;while(n--)*b++=0;}
typedef LONG (WINAPI *CONVERT_SD_FN)(PSECURITY_DESCRIPTOR,PSECURITY_DESCRIPTOR,PULONG);
void WINAPI start(void){
    char windows[260],self[512],path[]="?:\\B64PROF.TXT",resource[]="?:\\P64RES.EXE";DWORD i,j,size;FILETIME created,exited,kernel,user;
    if(!GetWindowsDirectoryA(windows,sizeof(windows))||windows[1]!=':')ExitProcess(97);path[0]=resource[0]=windows[0];
    logfd=CreateFileA(path,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(logfd==INVALID_HANDLE_VALUE)ExitProcess(98);
    v63_phase[0]=0x43a0d00d;v63_phase[1]=1;v63_phase[2]=GetCurrentProcessId();v63_phase[3]=GetCurrentThreadId();
    __asm__ volatile("movl %%fs:0x18,%0":"=r"(v63_phase[4]));
    GetProcessTimes(GetCurrentProcess(),&created,&exited,&kernel,&user);v63_phase[5]=created.dwLowDateTime;v63_phase[6]=created.dwHighDateTime;
    text("V64 PROFILE BEGIN pid ");hex(v63_phase[2]);text(" tid ");hex(v63_phase[3]);text(" TEB ");hex(v63_phase[4]);text(" creation ");hex(v63_phase[6]);hex(v63_phase[5]);text("\n");
    if(!GetModuleFileNameA(0,self,sizeof(self)))ExitProcess(96);
    for(i=0;i<8;i++){
        BYTE data[64];HANDLE update;HMODULE m;HRSRC r;HGLOBAL h;
        for(j=0;j<64;j++)data[j]=(BYTE)(j*17+i);
        if(!CopyFileA(self,resource,FALSE)){failures++;continue;}
        update=BeginUpdateResourceA(resource,TRUE);if(!update){failures++;continue;}
        if(!UpdateResourceA(update,MAKEINTRESOURCEA(10),"V63_NAME",0x409,data,i*7+1)){EndUpdateResourceA(update,TRUE);failures++;continue;}
        if(!EndUpdateResourceA(update,FALSE)){failures++;continue;}
        m=LoadLibraryExA(resource,0,LOAD_LIBRARY_AS_DATAFILE);r=m?FindResourceExA(m,MAKEINTRESOURCEA(10),"V63_NAME",0x409):0;h=r?LoadResource(m,r):0;
        if(!h||SizeofResource(m,r)!=i*7+1||!equal(LockResource(h),data,i*7+1))failures++;
        if(m)FreeLibrary(m);
    }
    text("RESOURCE_CASES 00000008 failures ");hex(failures);text("\n");v63_phase[1]=2;
    {
        CONVERT_SD_FN convert=(CONVERT_SD_FN)GetProcAddress(GetModuleHandleA("NTDLL.DLL"),"RtlAbsoluteToSelfRelativeSD");
        if(!convert)failures++;
        else for(i=0;i<32;i++){
            SECURITY_DESCRIPTOR sd;BYTE output[256];
            if(!InitializeSecurityDescriptor(&sd,SECURITY_DESCRIPTOR_REVISION)||!SetSecurityDescriptorDacl(&sd,(BOOL)(i&1),0,FALSE)){failures++;continue;}
            size=sizeof(output);if(convert(&sd,(PSECURITY_DESCRIPTOR)output,&size)!=0||size>sizeof(output)||!IsValidSecurityDescriptor((PSECURITY_DESCRIPTOR)output))failures++;
        }
    }
    text("NATIVE_SD_CASES 00000020 failures ");hex(failures);text("\n");v63_phase[1]=3;
    {
        static const DWORD formats[6]={1,4,8,16,24,32};HDC screen=GetDC(0),source=CreateCompatibleDC(screen);
        struct {BITMAPINFOHEADER header;RGBQUAD colors[256];} info;
        if(!screen||!source)failures++;
        else for(i=0;i<6;i++){
            HBITMAP dib;HGDIOBJ old;BYTE*bits;zero(&info,sizeof(info));info.header.biSize=sizeof(info.header);info.header.biWidth=8;info.header.biHeight=-8;info.header.biPlanes=1;info.header.biBitCount=(WORD)formats[i];
            if(formats[i]<=8){DWORD count=1u<<formats[i];info.header.biClrUsed=count;for(j=0;j<count;j++){BYTE c=(BYTE)(j*255/(count-1));info.colors[j].rgbRed=info.colors[j].rgbGreen=info.colors[j].rgbBlue=c;}}
            dib=CreateDIBSection(screen,(BITMAPINFO*)&info,DIB_RGB_COLORS,(void**)&bits,0,0);if(!dib){failures++;continue;}old=SelectObject(source,dib);
            if(!PatBlt(source,0,0,8,8,WHITENESS)||!BitBlt(screen,64,64,8,8,source,0,0,SRCCOPY))failures++;GdiFlush();if(GetPixel(screen,64,64)!=0xffffff)failures++;
            if(!PatBlt(source,0,0,8,8,BLACKNESS)||!BitBlt(screen,64,64,8,8,source,0,0,SRCCOPY))failures++;GdiFlush();if(GetPixel(screen,64,64)!=0)failures++;
            SelectObject(source,old);DeleteObject(dib);
        }
        if(source)DeleteDC(source);if(screen)ReleaseDC(0,screen);
    }
    text("SIX_BASIC_DIB_FORMATS failures ");hex(failures);text("\n");
    text(failures?"V64 PROFILE WORKLOAD FAIL\n":"V64 PROFILE WORKLOAD PASS\n");FlushFileBuffers(logfd);CloseHandle(logfd);
    v63_phase[1]=4;
    for(i=0;i<128;i++){
        HANDLE token=0;if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))failures++;
        else if(!CloseHandle(token))failures++;
    }
    v63_phase[1]=5;
    {
        typedef LONG (WINAPI *ATOMIC_FN)(volatile LONG*);
        ATOMIC_FN increment=(ATOMIC_FN)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"),"InterlockedIncrement");
        ATOMIC_FN decrement=(ATOMIC_FN)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"),"InterlockedDecrement");
        volatile LONG counter=0;
        if(!increment||!decrement)failures++;
        else for(i=0;i<256;i++){if(increment(&counter)!=1)failures++;if(decrement(&counter)!=0)failures++;}
        if(counter)failures++;
    }
    path[0]=windows[0];logfd=CreateFileA(path,GENERIC_WRITE,FILE_SHARE_READ,0,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,0);
    if(logfd==INVALID_HANDLE_VALUE)ExitProcess(94);SetFilePointer(logfd,0,0,FILE_END);
    text("TOKEN_128_INTERLOCKED_512 failures ");hex(failures);text("\n");
    text(failures?"V64 FINAL FAIL\n":"V64 FINAL PASS\n");FlushFileBuffers(logfd);CloseHandle(logfd);
    v63_phase[7]=failures;v63_phase[1]=0x63d00d;
    /* Keep this process generation and its core DLL mappings alive for capture. */
    for(;;)Sleep(1000);
}
