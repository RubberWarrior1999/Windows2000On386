
/* CRT-free private guest probe: deterministic monochrome pixels in six formats. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
static HANDLE logfd; static DWORD checks; static HDC captureDC; static DWORD *captureBits; static DWORD textExpected[80*32];
static void out(const char*s){DWORD n=0,w;while(s[n])n++;WriteFile(logfd,s,n,&w,0);FlushFileBuffers(logfd);}
static void number(DWORD x){char b[16];DWORD n=0,i,w;do{b[n++]=(char)('0'+x%10);x/=10;}while(x);for(i=0;i<n/2;i++){char c=b[i];b[i]=b[n-1-i];b[n-1-i]=c;}WriteFile(logfd,b,n,&w,0);}
static void fail(const char*s){out("FAIL ");out(s);out("\r\n");CloseHandle(logfd);ExitProcess(1);}
static DWORD white(DWORD x,DWORD y){return ((x/3+y/2)&1);}
static void capture(HDC source,int x,int y,int w,int h){if(!BitBlt(captureDC,0,0,w,h,source,x,y,SRCCOPY))fail("CAPTURE");GdiFlush();}
static DWORD pixel(int x,int y){return captureBits[y*96+x]&0xffffff;}
static void mirrors(HDC screen,HDC src){DWORD mode,x,y;for(mode=1;mode<=3;mode++){
 int sx=(mode&1)?15:0,sy=(mode&2)?15:0,sw=(mode&1)?-16:16,sh=(mode&2)?-16:16;
 if(!StretchBlt(screen,64,64,16,16,src,sx,sy,sw,sh,SRCCOPY))fail("MIRROR_STRETCH");GdiFlush();capture(screen,64,64,16,16);
 for(y=0;y<16;y++)for(x=0;x<16;x++){DWORD want=white((mode&1)?15-x:x,(mode&2)?15-y:y)?0xffffff:0;if(pixel(x,y)!=want){out("MIRROR_MODE=");number(mode);out(" X=");number(x);out(" Y=");number(y);out(" GOT=");number(pixel(x,y));out(" WANT=");number(want);out("\r\n");fail("MIRROR_PIXEL");}checks++;}
}out("MIRROR_H_V_HV PASS\r\n");}
static void pixels(HDC dc,int dx,int dy,int sx,int sy,int scale,DWORD rop){DWORD x,y;capture(dc,dx,dy,16*scale,16*scale);for(y=0;y<16*scale;y++)for(x=0;x<16*scale;x++){
 DWORD src=white(sx+x/scale,sy+y/scale),dest=1,w=src;COLORREF got;
 if(rop==SRCINVERT)w=src^dest;else if(rop==SRCAND)w=src&dest;else if(rop==SRCPAINT)w=src|dest;else if(rop==NOTSRCCOPY)w=!src;else if(rop==BLACKNESS)w=0;else if(rop==WHITENESS)w=1;
 got=pixel(x,y);if((x==0||x==16*scale-1)&&(y==0||y==16*scale-1)&&GetPixel(dc,dx+x,dy+y)!=got)fail("CAPTURE_GETPIXEL_ORACLE");if(got!=(w?RGB(255,255,255):RGB(0,0,0)))fail("PIXEL_MISMATCH");checks++;
}}

static volatile LONG running=1,total;static HANDLE workerThreads[2],cowMap;static DWORD counts[2],errors[2];
static LONG (WINAPI *atomic_cas)(volatile LONG*,LONG,LONG);static LONG (WINAPI *atomic_inc)(volatile LONG*);static LONG (WINAPI *atomic_exchange)(volatile LONG*,LONG);
static DWORD WINAPI stress_worker(void *arg){DWORD id=(DWORD)arg,n=0;BYTE value=(BYTE)(0x31+id);volatile BYTE *v=(volatile BYTE*)MapViewOfFile(cowMap,FILE_MAP_COPY,0,0,4096);if(!v){errors[id]=1;return 1;}
 while(atomic_cas(&running,1,1)){v[0]=value;v[4095]=(BYTE)~value;atomic_inc(&total);n++;Sleep(1);if(v[0]!=value||v[4095]!=(BYTE)~value){errors[id]=2;break;}}
 counts[id]=n;if(!UnmapViewOfFile((void*)v))errors[id]=3;return errors[id];}
static void begin_stress(void){char p[]="C:\\B59COW.BIN",win[260];static BYTE seed[4096];DWORD i,w;HANDLE file;
 atomic_cas=(void*)GetProcAddress(GetModuleHandleA("kernel32.dll"),"InterlockedCompareExchange");atomic_inc=(void*)GetProcAddress(GetModuleHandleA("kernel32.dll"),"InterlockedIncrement");atomic_exchange=(void*)GetProcAddress(GetModuleHandleA("kernel32.dll"),"InterlockedExchange");if(!atomic_cas||!atomic_inc||!atomic_exchange)fail("ATOMIC_EXPORTS");GetWindowsDirectoryA(win,260);p[0]=win[0];for(i=0;i<4096;i++)seed[i]=0x5a;
 file=CreateFileA(p,GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(file==INVALID_HANDLE_VALUE||!WriteFile(file,seed,4096,&w,0)||w!=4096)fail("STRESS_FILE");
 cowMap=CreateFileMappingA(file,0,PAGE_WRITECOPY,0,4096,0);CloseHandle(file);if(!cowMap)fail("STRESS_MAP");
 for(i=0;i<2;i++){workerThreads[i]=CreateThread(0,0,stress_worker,(void*)i,0,0);if(!workerThreads[i])fail("STRESS_THREAD");}out("CONCURRENT COW WORKERS STARTED\r\n");}
static void end_stress(void){DWORD status,i,code,w;char p[]="C:\\B59COW.BIN",win[260];static BYTE check[4096];HANDLE file;
 atomic_exchange(&running,0);status=WaitForMultipleObjects(2,workerThreads,TRUE,300000);if(status>=WAIT_OBJECT_0+2)fail("STRESS_WAIT");
 for(i=0;i<2;i++){if(!GetExitCodeThread(workerThreads[i],&code)||code||errors[i]||!counts[i])fail("STRESS_EXIT");CloseHandle(workerThreads[i]);}
 if((DWORD)total!=counts[0]+counts[1])fail("STRESS_COUNTER");CloseHandle(cowMap);GetWindowsDirectoryA(win,260);p[0]=win[0];file=CreateFileA(p,GENERIC_READ,FILE_SHARE_READ,0,OPEN_EXISTING,0,0);
 if(file==INVALID_HANDLE_VALUE||!ReadFile(file,check,4096,&w,0)||w!=4096)fail("STRESS_READ");CloseHandle(file);for(i=0;i<4096;i++)if(check[i]!=0x5a)fail("STRESS_COW_FILE_CHANGED");
 out("CONCURRENT_COW_INTERLOCKED PASS COUNTS=");number(counts[0]);out(",");number(counts[1]);out("\r\n");}
static void extended_apps(void){char win[260],system[260],line[1024],input[]="C:\\B59IN.TXT",sorted[]="C:\\B59SORT.TXT",copy[]="C:\\B59COPY.TXT",log[]="C:\\B59APP.TXT",buf[128];const char *expected="alpha\r\nbeta\r\ngamma\r\n";STARTUPINFOA si;PROCESS_INFORMATION pi;HANDLE f;DWORD i,j,w,n,status,code,start;BYTE *zero;
 GetWindowsDirectoryA(win,260);GetSystemDirectoryA(system,260);input[0]=sorted[0]=copy[0]=log[0]=win[0];logfd=CreateFileA(log,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(logfd==INVALID_HANDLE_VALUE)ExitProcess(80);out("BEGIN V59 APPLICATIONS\r\n");
 f=CreateFileA(input,GENERIC_WRITE,0,0,CREATE_ALWAYS,0,0);if(f==INVALID_HANDLE_VALUE||!WriteFile(f,"beta\r\nalpha\r\ngamma\r\n",20,&w,0)||w!=20)fail("APP_INPUT");CloseHandle(f);
 for(j=0;j<2;j++){lstrcpyA(line,system);lstrcatA(line,"\\cmd.exe /c ");if(j==0){lstrcatA(line,"sort < ");lstrcatA(line,input);lstrcatA(line," > ");lstrcatA(line,sorted);}else{lstrcatA(line,"copy /b ");lstrcatA(line,sorted);lstrcatA(line," ");lstrcatA(line,copy);lstrcatA(line," > NUL");}
 zero=(BYTE*)&si;for(i=0;i<sizeof(si);i++)zero[i]=0;zero=(BYTE*)&pi;for(i=0;i<sizeof(pi);i++)zero[i]=0;si.cb=sizeof(si);si.dwFlags=STARTF_USESHOWWINDOW;si.wShowWindow=SW_HIDE;start=GetTickCount();if(!CreateProcessA(0,line,0,0,FALSE,CREATE_NO_WINDOW,0,0,&si,&pi))fail("APP_CREATE");
 do{status=WaitForSingleObject(pi.hProcess,10000);}while(status==WAIT_TIMEOUT&&GetTickCount()-start<600000);if(status!=WAIT_OBJECT_0||!GetExitCodeProcess(pi.hProcess,&code)||code)fail("APP_EXIT");CloseHandle(pi.hThread);CloseHandle(pi.hProcess);
 f=CreateFileA(j?copy:sorted,GENERIC_READ,FILE_SHARE_READ,0,OPEN_EXISTING,0,0);if(f==INVALID_HANDLE_VALUE||!ReadFile(f,buf,128,&n,0)||n!=20)fail("APP_OUTPUT_SIZE");CloseHandle(f);for(i=0;i<20;i++)if(buf[i]!=expected[i])fail("APP_OUTPUT_CONTENT");out(j?"COPY APPLICATION PASS\r\n":"SORT APPLICATION PASS\r\n");}
 out("END V59 APPLICATIONS PASS\r\n");CloseHandle(logfd);}

void WINAPI start(void){
 char path[32]="C:\\B59LOAD.TXT",win[260];HDC screen,src,save,ref;HBITMAP backup;HGDIOBJ oldsave;DWORD formats[6]={1,4,8,16,24,32};DWORD rops[7]={SRCCOPY,SRCINVERT,SRCAND,SRCPAINT,NOTSRCCOPY,BLACKNESS,WHITENESS};DWORD f,op,x,y,k,round,start;
 struct {BITMAPINFOHEADER h;RGBQUAD colors[256];} info;BYTE *bits;HBITMAP dib;HGDIOBJ old;DWORD stride,bpp;volatile BYTE *clear=(volatile BYTE*)&info;
 if(GetWindowsDirectoryA(win,260)<3)ExitProcess(2);path[0]=win[0];logfd=CreateFileA(path,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(logfd==INVALID_HANDLE_VALUE)ExitProcess(3);
 out("BEGIN V59 COMBINED LOAD\r\n");screen=GetDC(0);if(!screen)fail("SCREEN");out("BITSPIXEL=");number(GetDeviceCaps(screen,BITSPIXEL));out(" PLANES=");number(GetDeviceCaps(screen,PLANES));out("\r\n");
{BITMAPINFO ci;BYTE *q=(BYTE*)&ci;DWORD n;HBITMAP cb;for(n=0;n<sizeof(ci);n++)q[n]=0;ci.bmiHeader.biSize=sizeof(BITMAPINFOHEADER);ci.bmiHeader.biWidth=96;ci.bmiHeader.biHeight=-64;ci.bmiHeader.biPlanes=1;ci.bmiHeader.biBitCount=32;captureDC=CreateCompatibleDC(screen);cb=CreateDIBSection(screen,&ci,DIB_RGB_COLORS,(void**)&captureBits,0,0);if(!captureDC||!cb||!captureBits)fail("CAPTURE_SETUP");SelectObject(captureDC,cb);}
 src=CreateCompatibleDC(screen);save=CreateCompatibleDC(screen);ref=CreateCompatibleDC(screen);backup=CreateCompatibleBitmap(screen,96,64);if(!src||!save||!ref||!backup)fail("SETUP");oldsave=SelectObject(save,backup);if(!BitBlt(save,0,0,96,64,screen,64,64,SRCCOPY))fail("BACKUP");
 if(!SetStretchBltMode(screen,COLORONCOLOR))fail("STRETCH_MODE");for(f=0;f<0;f++){
  bpp=formats[f];for(k=0;k<sizeof(info);k++)clear[k]=0;info.h.biSize=sizeof(BITMAPINFOHEADER);info.h.biWidth=37;info.h.biHeight=-37;info.h.biPlanes=1;info.h.biBitCount=(WORD)bpp;info.h.biCompression=BI_RGB;
  if(bpp<=8){DWORD count=1<<bpp;info.h.biClrUsed=count;for(k=0;k<count;k++){BYTE c=(BYTE)(k*255/(count-1));info.colors[k].rgbRed=c;info.colors[k].rgbGreen=c;info.colors[k].rgbBlue=c;}}
  dib=CreateDIBSection(screen,(BITMAPINFO*)&info,DIB_RGB_COLORS,(void**)&bits,0,0);if(!dib||!bits)fail("DIB_FORMAT");old=SelectObject(src,dib);stride=((37*bpp+31)/32)*4;GdiFlush();for(k=0;k<stride*37;k++)bits[k]=0;
  for(y=0;y<37;y++)for(x=0;x<37;x++)if(white(x,y)){BYTE *p=bits+y*stride;if(bpp==1)p[x/8]|=(BYTE)(128>>(x&7));else if(bpp==4)p[x/2]|=(BYTE)((x&1)?15:240);else if(bpp==8)p[x]=255;else if(bpp==16){p[2*x]=255;p[2*x+1]=127;}else for(k=0;k<bpp/8;k++)p[x*(bpp/8)+k]=255;}
  for(op=0;op<7;op++)for(round=0;round<4;round++){
   int dx=64+(int)round,dy=64+(int)(round%3);if(!PatBlt(screen,64,64,96,64,WHITENESS))fail("CLEAR");if(!BitBlt(screen,dx,dy,16,16,src,round,round%3,rops[op]))fail("BITBLT");GdiFlush();pixels(screen,dx,dy,round,round%3,1,rops[op]);
  }
  if(!SetStretchBltMode(screen,COLORONCOLOR))fail("STRETCH_MODE");if(!StretchBlt(screen,64,64,32,32,src,1,2,16,16,SRCCOPY))fail("STRETCHBLT");GdiFlush();pixels(screen,64,64,1,2,2,SRCCOPY);
  out("PRE_MIRROR_FORMAT=");number(bpp);out(" PASS\r\n");mirrors(screen,src);SelectObject(src,old);DeleteObject(dib);out("FORMAT=");number(bpp);out(" PASS\r\n");
 }
 /* Compare text rendered into a compatible bitmap and the real display. */
 dib=CreateCompatibleBitmap(screen,96,64);if(!dib)fail("TEXT_BITMAP");old=SelectObject(ref,dib);SelectObject(ref,GetStockObject(SYSTEM_FIXED_FONT));SelectObject(screen,GetStockObject(SYSTEM_FIXED_FONT));SetBkMode(ref,OPAQUE);SetBkMode(screen,OPAQUE);SetTextColor(ref,RGB(0,0,0));SetTextColor(screen,RGB(0,0,0));SetBkColor(ref,RGB(255,255,255));SetBkColor(screen,RGB(255,255,255));
 PatBlt(ref,0,0,96,64,WHITENESS);PatBlt(screen,64,64,96,64,WHITENESS);if(!TextOutA(ref,0,0,"V58 Ab09",8)||!TextOutA(screen,64,64,"V58 Ab09",8))fail("TEXT_OUT");GdiFlush();
 capture(ref,0,0,80,32);for(y=0;y<32;y++)for(x=0;x<80;x++)textExpected[y*80+x]=pixel(x,y);capture(screen,64,64,80,32);for(y=0;y<32;y++)for(x=0;x<80;x++){if(textExpected[y*80+x]!=pixel(x,y))fail("TEXT_COMPARE");checks++;}out("TEXT PASS\r\n");
 out("BEGIN SUSTAINED LOAD 300000 GUEST MS\r\n");begin_stress();start=GetTickCount();round=0;while(GetTickCount()-start<300000){if(!BitBlt(screen,64,64,80,32,ref,0,0,SRCCOPY)||!StretchBlt(screen,64,96,80,32,ref,0,0,40,16,SRCCOPY))fail("LOAD");GdiFlush();round++;Sleep(1);}
 end_stress();out("LOAD_ROUNDS=");number(round);out(" ELAPSED_MS=");number(GetTickCount()-start);out("\r\nPIXEL_CHECKS=");number(checks);out("\r\n");
 if(!BitBlt(screen,64,64,96,64,save,0,0,SRCCOPY))fail("RESTORE");GdiFlush();SelectObject(ref,old);DeleteObject(dib);SelectObject(save,oldsave);DeleteObject(backup);DeleteDC(src);DeleteDC(ref);DeleteDC(save);ReleaseDC(0,screen);out("END V59 COMBINED LOAD PASS\r\n");CloseHandle(logfd);extended_apps();ExitProcess(0);
}
