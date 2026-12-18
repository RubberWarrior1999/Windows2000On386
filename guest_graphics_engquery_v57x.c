#define WIN32_LEAN_AND_MEAN
#include <windows.h>
static HANDLE file;
static void out(const char*s){DWORD n=0,w;while(s[n])n++;WriteFile(file,s,n,&w,0);FlushFileBuffers(file);}
static void number(DWORD v){char b[16];DWORD n=0,j,w;do{b[n++]=(char)('0'+v%10);v/=10;}while(v);for(j=0;j<n/2;j++){char c=b[j];b[j]=b[n-j-1];b[n-j-1]=c;}WriteFile(file,b,n,&w,0);}
static void fail(const char*s){out("FAIL ");out(s);out("\r\n");CloseHandle(file);ExitProcess(1);}
void WINAPI start(void){
 char path[32]="C:\\B57GDI.TXT",win[260];HDC screen,src,save;HBITMAP dib,backup;HGDIOBJ oldsrc,oldsave;BITMAPINFO bi;DWORD *bits;DWORD i,x,y,phase,checks=0;volatile DWORD *zero=(volatile DWORD*)&bi;
 if(GetWindowsDirectoryA(win,260)<3)ExitProcess(2);path[0]=win[0];file=CreateFileA(path,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(file==INVALID_HANDLE_VALUE)ExitProcess(3);
 out("BEGIN ENGQUERY VGA GRAPHICS\r\n");screen=GetDC(0);if(!screen)fail("SCREEN_DC");out("BITSPIXEL=");number(GetDeviceCaps(screen,BITSPIXEL));out(" PLANES=");number(GetDeviceCaps(screen,PLANES));out("\r\n");
 src=CreateCompatibleDC(screen);save=CreateCompatibleDC(screen);if(!src||!save)fail("MEMORY_DC");
 for(i=0;i<sizeof(bi)/4;i++)zero[i]=0;bi.bmiHeader.biSize=sizeof(BITMAPINFOHEADER);bi.bmiHeader.biWidth=33;bi.bmiHeader.biHeight=-33;bi.bmiHeader.biPlanes=1;bi.bmiHeader.biBitCount=32;bi.bmiHeader.biCompression=BI_RGB;
 dib=CreateDIBSection(screen,&bi,DIB_RGB_COLORS,(void**)&bits,0,0);backup=CreateCompatibleBitmap(screen,40,40);if(!dib||!backup||!bits)fail("BITMAP");oldsrc=SelectObject(src,dib);oldsave=SelectObject(save,backup);if(!oldsrc||!oldsave)fail("SELECT");
 if(!BitBlt(save,0,0,40,40,screen,64,64,SRCCOPY))fail("SAVE_SCREEN");
 for(phase=0;phase<16;phase++){
   for(y=0;y<33;y++)for(x=0;x<33;x++)bits[y*33+x]=((x+y+phase)&1)?0xffffff:0;
   GdiFlush();if(!BitBlt(screen,64+phase%8,64+phase%5,16,16,src,phase%8,phase%5,SRCCOPY))fail("SCREEN_BITBLT");GdiFlush();
   for(y=0;y<16;y++)for(x=0;x<16;x++){COLORREF expected=((x+phase%8+y+phase%5+phase)&1)?RGB(255,255,255):RGB(0,0,0);COLORREF got=GetPixel(screen,64+phase%8+x,64+phase%5+y);if(got!=expected){BitBlt(screen,64,64,40,40,save,0,0,SRCCOPY);fail("PIXEL_READBACK");}checks++;}
 }
 if(!BitBlt(screen,64,64,40,40,save,0,0,SRCCOPY))fail("RESTORE_SCREEN");GdiFlush();SelectObject(src,oldsrc);SelectObject(save,oldsave);DeleteObject(dib);DeleteObject(backup);DeleteDC(src);DeleteDC(save);ReleaseDC(0,screen);
 out("SCREEN_PIXEL_CHECKS=");number(checks);out("\r\nEND ENGQUERY VGA GRAPHICS PASS\r\n");CloseHandle(file);ExitProcess(0);
}
