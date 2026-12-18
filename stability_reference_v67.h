/* Local Win32 application campaign; no screenshots, network or system stores. */
static void fp_rounding_campaign(void){
    static const double values[2]={1.5,-1.5};static const int want[4][2]={{2,-2},{1,-2},{2,-1},{1,-1}};
    WORD saved;DWORD which,mode,sign;int got;DWORD*r=v66_rows[0];
    __asm__ volatile("fnstcw %0":"=m"(saved));
    for(which=0;which<2;which++)for(mode=0;mode<4;mode++){
        CONTROL control=(CONTROL)GetProcAddress(modules[which],"_controlfp");
        if(!control){failures++;r[15]++;continue;}
        __asm__ volatile("fldcw %0"::"m"(saved));control(mode<<8,0x300);
        for(sign=0;sign<2;sign++){
            __asm__ volatile("fnclex;fldl %1;fistpl %0":"=m"(got):"m"(values[sign]):"st");
            r[14]++;if(got!=want[mode][sign]){r[15]++;failures++;}
        }
    }
    __asm__ volatile("fnclex;fldcw %0"::"m"(saved));
}

static void memory_campaign(void){
    DWORD i,seed=0x66ad1234;DWORD*r=v66_rows[0];DWORD*p=VirtualAlloc(0,1<<20,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
    if(!p){r[17]++;failures++;return;}
    for(i=0;i<(1<<18);i++){seed=seed*1664525u+1013904223u;p[i]=seed;}
    seed=0x66ad1234;
    for(i=0;i<(1<<18);i++){seed=seed*1664525u+1013904223u;r[16]++;if(p[i]!=seed){r[17]++;failures++;}}
    if(!VirtualFree(p,0,MEM_RELEASE)){r[17]++;failures++;}
}

static void graphics_campaign(void){
    BITMAPINFO info;DWORD i,j;BYTE*z=(BYTE*)&info;DWORD*pattern,*capture,*backup;DWORD*r=v66_rows[0];
    HDC screen=0,source=0,readback=0,save=0;HBITMAP a=0,b=0,c=0;HGDIOBJ oa=0,ob=0,oc=0;
    for(i=0;i<sizeof(info);i++)z[i]=0;
    info.bmiHeader.biSize=sizeof(BITMAPINFOHEADER);info.bmiHeader.biWidth=32;info.bmiHeader.biHeight=-32;
    info.bmiHeader.biPlanes=1;info.bmiHeader.biBitCount=32;info.bmiHeader.biCompression=BI_RGB;
    screen=GetDC(0);source=CreateCompatibleDC(screen);readback=CreateCompatibleDC(screen);save=CreateCompatibleDC(screen);
    a=CreateDIBSection(screen,&info,DIB_RGB_COLORS,(void**)&pattern,0,0);b=CreateDIBSection(screen,&info,DIB_RGB_COLORS,(void**)&capture,0,0);c=CreateDIBSection(screen,&info,DIB_RGB_COLORS,(void**)&backup,0,0);
    if(!screen||!source||!readback||!save||!a||!b||!c){r[19]++;failures++;goto done;}
    oa=SelectObject(source,a);ob=SelectObject(readback,b);oc=SelectObject(save,c);
    if(!BitBlt(save,0,0,32,32,screen,64,64,SRCCOPY)){r[19]++;failures++;goto done;}
    for(j=0;j<4;j++){
        for(i=0;i<1024;i++)pattern[i]=((i+(i>>5)+j)&1)?0xffffff:0;
        if(!BitBlt(screen,64,64,32,32,source,0,0,SRCCOPY)||!GdiFlush()||!BitBlt(readback,0,0,32,32,screen,64,64,SRCCOPY)||!GdiFlush()){r[19]++;failures++;break;}
        for(i=0;i<1024;i++){r[18]++;if((capture[i]&0xffffff)!=pattern[i]){r[19]++;failures++;}}
    }
    BitBlt(screen,64,64,32,32,save,0,0,SRCCOPY);GdiFlush();
done:
    if(oa)SelectObject(source,oa);if(ob)SelectObject(readback,ob);if(oc)SelectObject(save,oc);
    if(a)DeleteObject(a);if(b)DeleteObject(b);if(c)DeleteObject(c);
    if(source)DeleteDC(source);if(readback)DeleteDC(readback);if(save)DeleteDC(save);if(screen)ReleaseDC(0,screen);
}

static void handle_campaign(void){
    DWORD i;DWORD*r=v66_rows[0];
    for(i=0;i<32;i++){
        HANDLE event=CreateEventA(0,TRUE,FALSE,0);
        if(!event){r[26]++;failures++;continue;}
        if(WaitForSingleObject(event,0)!=WAIT_TIMEOUT||!SetEvent(event)||WaitForSingleObject(event,0)!=WAIT_OBJECT_0||!ResetEvent(event)||WaitForSingleObject(event,0)!=WAIT_TIMEOUT){r[26]++;failures++;}
        if(!CloseHandle(event)){r[26]++;failures++;}r[25]++;
    }
}

static void child_campaign(void){
    STARTUPINFOA si;PROCESS_INFORMATION pi;char command[512],name[]="?:\\B67SAPP.TXT",windows[260];BYTE*zero;DWORD i,code=0,got;char content[32];HANDLE file;DWORD*r=v66_rows[0];
    GetWindowsDirectoryA(windows,260);name[0]=windows[0];GetSystemDirectoryA(command,400);lstrcatA(command,"\\cmd.exe /c echo V67_CHILD_OK>");lstrcatA(command,name);
    zero=(BYTE*)&si;for(i=0;i<sizeof(si);i++)zero[i]=0;zero=(BYTE*)&pi;for(i=0;i<sizeof(pi);i++)zero[i]=0;
    si.cb=sizeof(si);si.dwFlags=STARTF_USESHOWWINDOW;si.wShowWindow=SW_HIDE;
    if(!CreateProcessA(0,command,0,0,FALSE,CREATE_NO_WINDOW,0,0,&si,&pi)){r[20]=GetLastError();failures++;return;}
    if(WaitForSingleObject(pi.hProcess,120000)!=WAIT_OBJECT_0||!GetExitCodeProcess(pi.hProcess,&code)||code){r[20]=code?code:0x66bad;failures++;}
    CloseHandle(pi.hThread);CloseHandle(pi.hProcess);file=CreateFileA(name,GENERIC_READ,FILE_SHARE_READ,0,OPEN_EXISTING,0,0);
    if(file==INVALID_HANDLE_VALUE){r[22]++;failures++;return;}
    got=0;if(!ReadFile(file,content,sizeof(content),&got,0)||got!=14){r[22]++;failures++;}
    else{for(i=0;i<12;i++)if(content[i]!="V67_CHILD_OK"[i]){r[22]++;failures++;}if(content[12]!='\r'||content[13]!='\n'){r[22]++;failures++;}}
    CloseHandle(file);r[21]++;
}

static void stability_campaign(void){
    DWORD began=GetTickCount();DWORD*r=v66_rows[0];
    do{fp_rounding_campaign();memory_campaign();graphics_campaign();handle_campaign();r[24]++;Sleep(10);}while(GetTickCount()-began<600000);
    child_campaign();r[27]=GetTickCount()-began;
}
