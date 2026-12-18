"""Keep the existing child diagnostics, derive every output drive from Windows."""
import hashlib,json
from build_checkpoint_probes_v58 import build
from investigate_boot_v58 import OUT
def main():
    old=OUT/'combined-control/child-only.c';text=old.read_text()
    text=text.replace('char line[512],buf[64];',r'char line[512],buf[64],win[260],logpath[]="C:\\B58DRV.TXT",resultpath[]="C:\\B58CMD.TXT",stdpath[]="C:\\B58STD.TXT";')
    before=r'child_logfd=CreateFileA("C:\\B58CHD.TXT",';assert before in text
    text=text.replace(before,'if(GetWindowsDirectoryA(win,260)<3)ExitProcess(4);logpath[0]=resultpath[0]=stdpath[0]=win[0];child_logfd=CreateFileA(logpath,')
    text=text.replace(r'CreateFileA("C:\\B58CMD.TXT",','CreateFileA(resultpath,').replace(r'CreateFileA("C:\\B58STD.TXT",','CreateFileA(stdpath,')
    before=r'lstrcatA(line,"\\cmd.exe /c echo V58_CHILD_OK > C:\\B58CMD.TXT");';assert before in text
    text=text.replace(before,r'lstrcatA(line,"\\cmd.exe /c echo V58_CHILD_OK > ");lstrcatA(line,resultpath);')
    text=text.replace('p=(BYTE*)&si;', 'child_out("WINDOWS_DIR=");child_out(win);child_out(" LOGICAL_DRIVES=");child_number(GetLogicalDrives());child_out("\\r\\n");p=(BYTE*)&si;')
    root=OUT/'child-drive';root.mkdir(exist_ok=False);c=root/'probe.c';c.write_text(text);r=build(c,root/'probe.exe',['-lkernel32']);r.update(previous_source_SHA256=hashlib.sha256(old.read_bytes()).hexdigest(),outputs_follow_GetWindowsDirectory=True,modes=['No explicit standard handles','Explicit inheritable standard handles'],production_binary_changed=False)
    (root/'manifest.json').write_text(json.dumps(r,indent=2));print('DRIVE-AWARE CHILD PROBE BUILT',flush=True)
if __name__=='__main__':main()
