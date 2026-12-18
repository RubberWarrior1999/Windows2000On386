/* Fixed owned threads and deterministic64KiB persistence; no private CRT. */
static volatile DWORD reference_workers[4][4];
static DWORD WINAPI reference_worker(void*arg){
    DWORD id=(DWORD)arg,i,x=0x67ab1234u+id*0x11111111u;
    reference_workers[id][0]=GetCurrentThreadId();
    for(i=0;i<65536;i++){x=(x^i)*16777619u;reference_workers[id][1]=i+1;}
    reference_workers[id][2]=x;reference_workers[id][3]=0x67c001ed;return 0;
}
static void reference_threads(void){
    HANDLE threads[4];DWORD i,id,code,wait,err,flags;LARGE_INTEGER before,after;
    v67_diagnostic[0]=0x67d1a601;v67_diagnostic[1]=GetTickCount();QueryPerformanceCounter(&before);
    for(i=0;i<4;i++){
        threads[i]=CreateThread(0,0,reference_worker,(void*)i,0,&id);v67_diagnostic[4+i]=(DWORD)threads[i];v67_diagnostic[8+i]=id;
        if(!threads[i]){v67_diagnostic[12+i]=GetLastError();failures++;return;}
        SetLastError(0);v67_diagnostic[16+i]=GetHandleInformation(threads[i],&flags);v67_diagnostic[20+i]=GetLastError();
    }
    SetLastError(0);wait=WaitForMultipleObjects(4,threads,TRUE,30000);err=GetLastError();QueryPerformanceCounter(&after);v67_diagnostic[24]=wait;v67_diagnostic[25]=err;v67_diagnostic[26]=GetTickCount();v67_diagnostic[27]=before.LowPart;v67_diagnostic[28]=before.HighPart;v67_diagnostic[29]=after.LowPart;v67_diagnostic[30]=after.HighPart;
    /* WaitAll success spans all nCount success statuses, not only zero. */
    if(wait-WAIT_OBJECT_0>=4)failures++;
    for(i=0;i<4;i++){
        v67_diagnostic[32+i]=WaitForSingleObject(threads[i],5000);code=0xffffffffu;v67_diagnostic[36+i]=GetExitCodeThread(threads[i],&code);v67_diagnostic[40+i]=code;v67_diagnostic[44+i]=reference_workers[i][1];v67_diagnostic[48+i]=reference_workers[i][2];v67_diagnostic[52+i]=reference_workers[i][3];
        if(v67_diagnostic[32+i]!=WAIT_OBJECT_0||!v67_diagnostic[36+i]||code||reference_workers[i][1]!=65536||reference_workers[i][3]!=0x67c001ed)failures++;
        CloseHandle(threads[i]);
    }
    v67_diagnostic[2]=GetTickCount();
}
static BYTE reference_buffer[4096];
static void reference_file(DWORD seq){
    char path[]="?:\\B67EIO.BIN";DWORD b,i,got,done;HANDLE f;DWORD*p=(DWORD*)reference_buffer;
    path[0]=drive;
    if(seq==2){
        f=CreateFileA(path,GENERIC_WRITE,0,0,CREATE_NEW,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_WRITE_THROUGH,0);
        if(f==INVALID_HANDLE_VALUE){v67_diagnostic[56]=GetLastError();failures++;return;}
        for(b=0;b<16;b++){
            for(i=0;i<1024;i++)p[i]=0x67abcdefu+(b*1024+i)*0x9e3779b9u;
            done=0;if(!WriteFile(f,reference_buffer,4096,&done,0)||done!=4096){v67_diagnostic[57]++;failures++;break;}
        }
        if(!FlushFileBuffers(f)){v67_diagnostic[57]++;failures++;}CloseHandle(f);
    }
    f=CreateFileA(path,GENERIC_READ,FILE_SHARE_READ,0,OPEN_EXISTING,0,0);
    if(f==INVALID_HANDLE_VALUE){v67_diagnostic[58]=GetLastError();failures++;return;}
    for(b=0;b<16;b++){
        got=0;if(!ReadFile(f,reference_buffer,4096,&got,0)||got!=4096){v67_diagnostic[59]++;failures++;break;}
        for(i=0;i<1024;i++)if(p[i]!=0x67abcdefu+(b*1024+i)*0x9e3779b9u){v67_diagnostic[59]++;failures++;}
        v67_diagnostic[60]++;
    }
    CloseHandle(f);v67_diagnostic[61]=seq;
}
