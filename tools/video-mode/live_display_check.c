/* Read-only live display inspection. i386, CRT-free, no display changes. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0500
#include <windows.h>
static char text[4096];static DWORD used;
static void add(const char*s){while(*s && used<sizeof(text)-1)text[used++]=*s++;}
static void number(DWORD v){char b[16];DWORD n=0;do{b[n++]=(char)('0'+v%10);v/=10;}while(v);while(n && used<sizeof(text)-1)text[used++]=b[--n];}
static void field(const char*s,DWORD v){add(s);number(v);add("\r\n");}
void WINAPI start(void){
 char win[260],path[32]="D:\\VCHK1219.TXT",link[260]="D:\\DOCUME~1\\ALLUSE~1.1\\STARTM~1\\PROGRAMS\\STARTUP\\VC1219.LNK";HDC dc;HANDLE f;DWORD written=0,n,bits,planes;DEVMODEA mode;DISPLAY_DEVICEA device;volatile BYTE*p;
 if(GetWindowsDirectoryA(win,260)<3)ExitProcess(2);path[0]=link[0]=win[0];
 /* Only remove the diagnostic shortcut that this delivery created. */
 DeleteFileA(link);
 dc=GetDC(0);if(!dc)ExitProcess(3);bits=GetDeviceCaps(dc,BITSPIXEL);planes=GetDeviceCaps(dc,PLANES);
 add("VCHK386_LIVE_DISPLAY_V1\r\n");field("BITSPIXEL=",bits);field("PLANES=",planes);field("TOTAL_BITS=",bits*planes);field("HORZRES=",GetDeviceCaps(dc,HORZRES));field("VERTRES=",GetDeviceCaps(dc,VERTRES));field("RASTERCAPS=",GetDeviceCaps(dc,RASTERCAPS));field("NUMCOLORS=",GetDeviceCaps(dc,NUMCOLORS));field("TICK_COUNT=",GetTickCount());ReleaseDC(0,dc);
 p=(volatile BYTE*)&mode;for(n=0;n<sizeof(mode);n++)p[n]=0;mode.dmSize=sizeof(mode);
 if(EnumDisplaySettingsA(0,ENUM_CURRENT_SETTINGS,&mode)){field("CURRENT_MODE_BITS=",mode.dmBitsPerPel);field("CURRENT_MODE_WIDTH=",mode.dmPelsWidth);field("CURRENT_MODE_HEIGHT=",mode.dmPelsHeight);field("CURRENT_MODE_HZ=",mode.dmDisplayFrequency);}else field("ENUM_MODE_ERROR=",GetLastError());
 p=(volatile BYTE*)&device;for(n=0;n<sizeof(device);n++)p[n]=0;device.cb=sizeof(device);
 if(EnumDisplayDevicesA(0,0,&device,0)){add("DEVICE_NAME=");add(device.DeviceName);add("\r\nDEVICE_STRING=");add(device.DeviceString);add("\r\nDEVICE_KEY=");add(device.DeviceKey);add("\r\n");field("DEVICE_FLAGS=",device.StateFlags);}else field("ENUM_DEVICE_ERROR=",GetLastError());
 add("END_VCHK386\r\n");f=CreateFileA(path,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_WRITE_THROUGH,0);if(f==INVALID_HANDLE_VALUE)ExitProcess(4);
 if(!WriteFile(f,text,used,&written,0)||written!=used||!FlushFileBuffers(f)){CloseHandle(f);ExitProcess(5);}CloseHandle(f);ExitProcess(0);
}
