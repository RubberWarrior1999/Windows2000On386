"""Build two independent checkpoint probes; retain the previous GDI probe."""
import hashlib,json,subprocess
from pathlib import Path
from recover_windows_v57x import R,O
from investigate_boot_v58 import OUT
def build(source,exe,libraries):
    cc=R.parent/'StreetChaves_1.5A/reconstruccion_cpp/herramientas/w64devkit/bin/i686-w64-mingw32-gcc.exe'
    args=[str(cc),'-march=i386','-mno-sse','-mno-mmx','-O2','-fno-builtin','-fno-stack-protector','-nostdlib','-Wl,--subsystem,windows','-Wl,--entry,_start@0','-o',str(exe),str(source),*libraries]
    result=subprocess.run(args,capture_output=True,text=True,creationflags=0x08000000);assert result.returncode==0,result.stderr
    return dict(source=str(source),source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),executable=str(exe),exe_sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),compiler_SHA256=hashlib.sha256(cc.read_bytes()).hexdigest(),arguments=args)
def main():
    out=OUT/'checkpoint-probes';out.mkdir(exist_ok=True)
    source=(R/'guest_graphics_v58.c').read_text();assert hashlib.sha256(source.encode()).hexdigest()=='b2d9905541a17b863f481bda092e176b990041b2f7d2cb79399150362fecfe7b'
    source=source.replace('static HANDLE logfd; static DWORD checks;','static HANDLE logfd; static DWORD checks; static HDC captureDC; static DWORD *captureBits; static DWORD textExpected[80*32];')
    hook='static void pixels(HDC dc'
    extra='''static void capture(HDC source,int x,int y,int w,int h){if(!BitBlt(captureDC,0,0,w,h,source,x,y,SRCCOPY))fail("CAPTURE");GdiFlush();}
static DWORD pixel(int x,int y){return captureBits[y*96+x]&0xffffff;}
static void mirrors(HDC screen,HDC src){DWORD mode,x,y;for(mode=1;mode<=3;mode++){
 int sx=(mode&1)?16:0,sy=(mode&2)?16:0,sw=(mode&1)?-16:16,sh=(mode&2)?-16:16;
 if(!StretchBlt(screen,64,64,16,16,src,sx,sy,sw,sh,SRCCOPY))fail("MIRROR_STRETCH");GdiFlush();capture(screen,64,64,16,16);
 for(y=0;y<16;y++)for(x=0;x<16;x++){DWORD want=white((mode&1)?15-x:x,(mode&2)?15-y:y)?0xffffff:0;if(pixel(x,y)!=want)fail("MIRROR_PIXEL");checks++;}
}out("MIRROR_H_V_HV PASS\\r\\n");}
'''
    source=source.replace(hook,extra+hook)
    source=source.replace('DWORD x,y;for(y=0;y<16*scale;y++)','DWORD x,y;capture(dc,dx,dy,16*scale,16*scale);for(y=0;y<16*scale;y++)')
    source=source.replace('got=GetPixel(dc,dx+x,dy+y);','got=pixel(x,y);if((x==0||x==16*scale-1)&&(y==0||y==16*scale-1)&&GetPixel(dc,dx+x,dy+y)!=got)fail("CAPTURE_GETPIXEL_ORACLE");')
    initialization='''{BITMAPINFO ci;BYTE *q=(BYTE*)&ci;DWORD n;HBITMAP cb;for(n=0;n<sizeof(ci);n++)q[n]=0;ci.bmiHeader.biSize=sizeof(BITMAPINFOHEADER);ci.bmiHeader.biWidth=96;ci.bmiHeader.biHeight=-64;ci.bmiHeader.biPlanes=1;ci.bmiHeader.biBitCount=32;captureDC=CreateCompatibleDC(screen);cb=CreateDIBSection(screen,&ci,DIB_RGB_COLORS,(void**)&captureBits,0,0);if(!captureDC||!cb||!captureBits)fail("CAPTURE_SETUP");SelectObject(captureDC,cb);}
'''
    source=source.replace(' src=CreateCompatibleDC(screen);',initialization+' src=CreateCompatibleDC(screen);')
    source=source.replace('  SelectObject(src,old);DeleteObject(dib);','  mirrors(screen,src);SelectObject(src,old);DeleteObject(dib);')
    old='for(y=0;y<32;y++)for(x=0;x<80;x++){if(GetPixel(ref,x,y)!=GetPixel(screen,64+x,64+y))fail("TEXT_COMPARE");checks++;}'
    new='capture(ref,0,0,80,32);for(y=0;y<32;y++)for(x=0;x<80;x++)textExpected[y*80+x]=pixel(x,y);capture(screen,64,64,80,32);for(y=0;y<32;y++)for(x=0;x<80;x++){if(textExpected[y*80+x]!=pixel(x,y))fail("TEXT_COMPARE");checks++;}'
    assert old in source;source=source.replace(old,new).replace('B58GDI.TXT','B58MIR.TXT').replace('V58 GRAPHICS','V58 MIRROR GRAPHICS').replace('<120000','<180000')
    graphic=out/'graphics-mirror.c';graphic.write_text(source);graphics=build(graphic,out/'graphics-mirror.exe',['-lkernel32','-lgdi32','-luser32'])
    app=(O/'arithmetic-AB/wait-oracle-fixed/probe.c').read_text().replace('B57AB.TXT','B58APP.TXT').replace('B57DATA.BIN','B58DATA.BIN').replace('B57COW.BIN','B58COW.BIN').replace('V57X ARITHMETIC AB','V58 APPLICATIONS')
    child='''{STARTUPINFOA si;PROCESS_INFORMATION pi;char line[512],marker[64];DWORD n,code,got;HANDLE childlog;BYTE *zero=(BYTE*)&si;for(n=0;n<sizeof(si);n++)zero[n]=0;zero=(BYTE*)&pi;for(n=0;n<sizeof(pi);n++)zero[n]=0;si.cb=sizeof(si);si.dwFlags=STARTF_USESHOWWINDOW;si.wShowWindow=SW_HIDE;
 n=GetSystemDirectoryA(line,400);if(!n||n>=400)fail("CHILD_PATH");lstrcatA(line,"\\\\cmd.exe /c echo V58_CHILD_OK > C:\\\\B58CMD.TXT");if(!CreateProcessA(0,line,0,0,FALSE,CREATE_NO_WINDOW,0,0,&si,&pi))fail("CHILD_START");if(WaitForSingleObject(pi.hProcess,120000)!=WAIT_OBJECT_0||!GetExitCodeProcess(pi.hProcess,&code)||code)fail("CHILD_EXIT");CloseHandle(pi.hThread);CloseHandle(pi.hProcess);childlog=CreateFileA("C:\\\\B58CMD.TXT",GENERIC_READ,FILE_SHARE_READ,0,OPEN_EXISTING,0,0);if(childlog==INVALID_HANDLE_VALUE||!ReadFile(childlog,marker,64,&got,0)||got<12)fail("CHILD_LOG");for(n=0;n<12;n++)if(marker[n]!="V58_CHILD_OK"[n]&&n<12-1)fail("CHILD_CONTENT");CloseHandle(childlog);out("CMD_APPLICATION PASS\\r\\n");}
'''
    app=app.replace('out("COW PASS\\r\\nEND V58 APPLICATIONS PASS\\r\\n");','out("COW PASS\\r\\n");'+child+'out("END V58 APPLICATIONS PASS\\r\\n");')
    app=app.replace('marker[n]!="V58_CHILD_OK"[n]&&n<12-1','marker[n]!="V58_CHILD_OK"[n]')
    assert 'CMD_APPLICATION PASS' in app
    application=out/'applications.c';application.write_text(app);apps=build(application,out/'applications.exe',['-lkernel32'])
    report=dict(graphics=graphics,applications=apps,graphics_expected_pixel_checks=56320,graphics_sustained_guest_ms=180000,screen_capture='Real screen copied to a top-down 32bpp DIB; four GetPixel corner cross-checks per raster/scale operation; mathematical pixel oracle preserved',mirrors=['horizontal','vertical','both'],previous_probe_unchanged=True,production_promoted=False)
    (out/'manifest.json').write_text(json.dumps(report,indent=2));print('CHECKPOINT PROBES BUILT',flush=True)
if __name__=='__main__':main()
