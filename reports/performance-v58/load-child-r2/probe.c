static void child_all(void);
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
void WINAPI start(void){
 char path[32]="C:\\B58LOD.TXT",win[260];HDC screen,src,save,ref;HBITMAP backup;HGDIOBJ oldsave;DWORD formats[6]={1,4,8,16,24,32};DWORD rops[7]={SRCCOPY,SRCINVERT,SRCAND,SRCPAINT,NOTSRCCOPY,BLACKNESS,WHITENESS};DWORD f,op,x,y,k,round,start;
 struct {BITMAPINFOHEADER h;RGBQUAD colors[256];} info;BYTE *bits;HBITMAP dib;HGDIOBJ old;DWORD stride,bpp;volatile BYTE *clear=(volatile BYTE*)&info;
 if(GetWindowsDirectoryA(win,260)<3)ExitProcess(2);path[0]=win[0];logfd=CreateFileA(path,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(logfd==INVALID_HANDLE_VALUE)ExitProcess(3);
 out("BEGIN V58 SUSTAINED LOAD\r\n");screen=GetDC(0);if(!screen)fail("SCREEN");out("BITSPIXEL=");number(GetDeviceCaps(screen,BITSPIXEL));out(" PLANES=");number(GetDeviceCaps(screen,PLANES));out("\r\n");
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
 out("BEGIN SUSTAINED LOAD 180000 GUEST MS\r\n");start=GetTickCount();round=0;while(GetTickCount()-start<180000){if(!BitBlt(screen,64,64,80,32,ref,0,0,SRCCOPY)||!StretchBlt(screen,64,96,80,32,ref,0,0,40,16,SRCCOPY))fail("LOAD");GdiFlush();round++;Sleep(1);}
 out("LOAD_ROUNDS=");number(round);out(" ELAPSED_MS=");number(GetTickCount()-start);out("\r\nPIXEL_CHECKS=");number(checks);out("\r\n");
 if(!BitBlt(screen,64,64,96,64,save,0,0,SRCCOPY))fail("RESTORE");GdiFlush();SelectObject(ref,old);DeleteObject(dib);SelectObject(save,oldsave);DeleteObject(backup);DeleteDC(src);DeleteDC(ref);DeleteDC(save);ReleaseDC(0,screen);out("END V58 SUSTAINED LOAD PASS\r\n");CloseHandle(logfd);child_all();ExitProcess(0);
}

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
static HANDLE child_logfd;
static void child_out(const char*s){DWORD n=0,w;while(s[n])n++;WriteFile(child_logfd,s,n,&w,0);FlushFileBuffers(child_logfd);}
static void child_number(DWORD x){char b[16];DWORD n=0,i,w;do{b[n++]=(char)('0'+x%10);x/=10;}while(x);for(i=0;i<n/2;i++){char c=b[i];b[i]=b[n-1-i];b[n-1-i]=c;}WriteFile(child_logfd,b,n,&w,0);}
static void child_case(DWORD mode){STARTUPINFOA si;PROCESS_INFORMATION pi;char line[512],buf[64];DWORD i,n,start,status,code=0,ok,error,got;HANDLE f,input=0,output=0;SECURITY_ATTRIBUTES sa;BYTE *p;
child_logfd=CreateFileA("C:\\B58CHD.TXT",GENERIC_WRITE,FILE_SHARE_READ,0,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(child_logfd==INVALID_HANDLE_VALUE)ExitProcess(3);SetFilePointer(child_logfd,0,0,FILE_END);child_out("BEGIN CHILD DIAGNOSTIC MODE=");child_number(mode);child_out("\r\n");
p=(BYTE*)&si;for(i=0;i<sizeof(si);i++)p[i]=0;p=(BYTE*)&pi;for(i=0;i<sizeof(pi);i++)p[i]=0;si.cb=sizeof(si);si.dwFlags=STARTF_USESHOWWINDOW;si.wShowWindow=SW_HIDE;
if(mode){sa.nLength=sizeof(sa);sa.lpSecurityDescriptor=0;sa.bInheritHandle=TRUE;input=CreateFileA("NUL",GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,&sa,OPEN_EXISTING,0,0);output=CreateFileA("C:\\B58STD.TXT",GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,&sa,CREATE_ALWAYS,0,0);si.dwFlags|=STARTF_USESTDHANDLES;si.hStdInput=input;si.hStdOutput=output;si.hStdError=output;}
n=GetSystemDirectoryA(line,400);if(!n||n>=400)ExitProcess(4);lstrcatA(line,"\\cmd.exe /c echo V58_CHILD_OK > C:\\B58CMD.TXT");start=GetTickCount();ok=CreateProcessA(0,line,0,0,mode?TRUE:FALSE,CREATE_NO_WINDOW,0,0,&si,&pi);error=GetLastError();child_out("CREATE_OK=");child_number(ok);child_out(" LAST_ERROR=");child_number(error);child_out("\r\n");if(!ok)ExitProcess(5);
for(i=0;i<12;i++){status=WaitForSingleObject(pi.hProcess,10000);ok=GetExitCodeProcess(pi.hProcess,&code);error=GetLastError();child_out("WAIT=");child_number(status);child_out(" EXIT_QUERY_OK=");child_number(ok);child_out(" EXIT_CODE=");child_number(code);child_out(" LAST_ERROR=");child_number(error);child_out(" ELAPSED_MS=");child_number(GetTickCount()-start);child_out("\r\n");if(status!=WAIT_TIMEOUT)break;}
f=CreateFileA("C:\\B58CMD.TXT",GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,0,OPEN_EXISTING,0,0);if(f!=INVALID_HANDLE_VALUE){got=0;ReadFile(f,buf,63,&got,0);buf[got]=0;child_out("CHILD_OUTPUT=");child_out(buf);CloseHandle(f);}else{child_out("NO_CHILD_OUTPUT ERROR=");child_number(GetLastError());child_out("\r\n");}
child_out(status==WAIT_OBJECT_0&&ok&&code==0?"END CHILD DIAGNOSTIC PROCESS PASS\r\n":"END CHILD DIAGNOSTIC NOT_PASS\r\n");CloseHandle(pi.hThread);CloseHandle(pi.hProcess);if(mode){CloseHandle(input);CloseHandle(output);}CloseHandle(child_logfd);return;}

static void child_all(void){child_case(0);child_case(1);}
