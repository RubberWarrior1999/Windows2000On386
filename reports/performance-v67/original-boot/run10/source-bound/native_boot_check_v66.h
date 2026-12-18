/* Restore standard native autocheck through the guest registry API, never
 * clear filesystem flags by hand. Old hive bytes remain in the exact CAS. */
volatile DWORD v66_maintenance[16];
static void native_boot_check(BOOL previous){
    static const WCHAR standard[]=L"autocheck autochk *\0";
    WCHAR value[256];DWORD bytes=sizeof(value),kind=0,returned=0,flags=0xffffffffu;HKEY key=0;LONG status;HANDLE volume;
    char path[]="\\\\.\\?:";DWORD i;BYTE*z=(BYTE*)value;
    for(i=0;i<sizeof(value);i++)z[i]=0;
    v66_maintenance[0]=0x66fa7007;v66_maintenance[1]=previous;v66_maintenance[2]=drive;
    status=RegOpenKeyExW(HKEY_LOCAL_MACHINE,L"SYSTEM\\CurrentControlSet\\Control\\Session Manager",0,KEY_QUERY_VALUE|KEY_SET_VALUE,&key);
    v66_maintenance[3]=status;
    if(status==ERROR_SUCCESS){
        status=RegQueryValueExW(key,L"BootExecute",0,&kind,(BYTE*)value,&bytes);
        v66_maintenance[4]=kind;v66_maintenance[5]=bytes;
        if(status==ERROR_SUCCESS&&bytes<=sizeof(value))v66_maintenance[6]=fnv((BYTE*)value,bytes);else failures++;
        if(!previous)status=RegSetValueExW(key,L"BootExecute",0,REG_MULTI_SZ,(BYTE*)standard,sizeof(standard));
        v66_maintenance[7]=status;if(status!=ERROR_SUCCESS)failures++;
        bytes=sizeof(value);kind=0;status=RegQueryValueExW(key,L"BootExecute",0,&kind,(BYTE*)value,&bytes);
        v66_maintenance[8]=status;v66_maintenance[9]=bytes;v66_maintenance[10]=kind;
        if(status==ERROR_SUCCESS&&kind==REG_MULTI_SZ&&bytes==sizeof(standard)){
            v66_maintenance[11]=1;
            for(i=0;i<sizeof(standard);i++)if(((BYTE*)value)[i]!=((BYTE*)standard)[i])v66_maintenance[11]=0;
        }
        if(!v66_maintenance[11])failures++;RegCloseKey(key);
    }else failures++;
    path[4]=drive;volume=CreateFileA(path,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,0,OPEN_EXISTING,0,0);
    if(volume!=INVALID_HANDLE_VALUE){
        SetLastError(0);v66_maintenance[12]=DeviceIoControl(volume,0x90078,0,0,&flags,sizeof(flags),&returned,0);
        v66_maintenance[13]=flags;v66_maintenance[14]=GetLastError();CloseHandle(volume);
    }else v66_maintenance[14]=GetLastError();
    v66_maintenance[15]=fnv((BYTE*)v66_maintenance,60);
}
