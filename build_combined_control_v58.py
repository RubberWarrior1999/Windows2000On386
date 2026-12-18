"""One native boot validates mirror semantics and independent child I/O contracts."""
import json,re,hashlib
from build_checkpoint_probes_v58 import build
from build_child_diagnostic_v58 import SOURCE
from investigate_boot_v58 import OUT
def main():
    child=SOURCE.replace('void WINAPI start(void)','static void child_case(DWORD mode)').replace('HANDLE f;BYTE *p;','HANDLE f,input=0,output=0;SECURITY_ATTRIBUTES sa;BYTE *p;')
    child=child.replace('CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(logfd','OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(logfd')
    child=child.replace('out("BEGIN CHILD DIAGNOSTIC\\r\\n");','SetFilePointer(logfd,0,0,FILE_END);out("BEGIN CHILD DIAGNOSTIC MODE=");number(mode);out("\\r\\n");')
    setup=r'''if(mode){sa.nLength=sizeof(sa);sa.lpSecurityDescriptor=0;sa.bInheritHandle=TRUE;input=CreateFileA("NUL",GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,&sa,OPEN_EXISTING,0,0);output=CreateFileA("C:\\B58STD.TXT",GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,&sa,CREATE_ALWAYS,0,0);si.dwFlags|=STARTF_USESTDHANDLES;si.hStdInput=input;si.hStdOutput=output;si.hStdError=output;}
'''
    child=child.replace('n=GetSystemDirectoryA',setup+'n=GetSystemDirectoryA').replace('FALSE,CREATE_NO_WINDOW','mode?TRUE:FALSE,CREATE_NO_WINDOW').replace('i<60','i<12')
    child=child.replace('CloseHandle(logfd);ExitProcess(0);','if(mode){CloseHandle(input);CloseHandle(output);}CloseHandle(logfd);return;')
    for a,b in [('logfd','child_logfd'),('number','child_number'),('out','child_out')]:child=re.sub(r'\b'+a+r'\b',b,child)
    child+='\nstatic void child_all(void){child_case(0);child_case(1);}\n'
    graphics=(OUT/'checkpoint-probes-r2/graphics.c').read_text();graphics='static void child_all(void);\n'+graphics
    assert graphics.count('CloseHandle(logfd);ExitProcess(0);')==1
    graphics=graphics.replace('CloseHandle(logfd);ExitProcess(0);','CloseHandle(logfd);child_all();ExitProcess(0);')
    root=OUT/'combined-control';root.mkdir(exist_ok=False);source=root/'probe.c';source.write_text(graphics+'\n'+child)
    r=build(source,root/'probe.exe',['-lkernel32','-lgdi32','-luser32']);r.update(graphics_source_SHA256=hashlib.sha256((OUT/'checkpoint-probes-r2/graphics.c').read_bytes()).hexdigest(),child_modes=['Original GUI parent without explicit standard handles','Explicit inheritable NUL input and file stdout/stderr'],child_timeout_ms_per_mode=120000)
    (root/'manifest.json').write_text(json.dumps(r,indent=2));print('COMBINED NATIVE CONTROL BUILT',flush=True)
    alone=root/'child-only.c';alone.write_text(child+'\nvoid WINAPI start(void){child_all();ExitProcess(0);}\n');r=build(alone,root/'child-only.exe',['-lkernel32']);(root/'child-only-manifest.json').write_text(json.dumps(r,indent=2))
if __name__=='__main__':main()
