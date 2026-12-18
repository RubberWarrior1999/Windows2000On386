"""Explicit committed-stack margin for this consumer, never a global claim."""
import json
from pathlib import Path
from v67_common import *
import rebuild_campaign_v67

def main():
    folder=OUT/'crypto-public';prior=json.loads((folder/'build.json').read_text());source=Path(prior['source']);text=source.read_text()
    anchor='DWORD id=(DWORD)argument,i;DWORD*r=v66_rows[3+active_variant*8+id];r[1]=3;r[4]=GetCurrentThreadId();';assert text.count(anchor)==1
    text=text.replace(anchor,anchor+'{DWORD sp,limit;__asm__ volatile("movl %%esp,%0;movl %%fs:8,%1":"=r"(sp),"=r"(limit));r[20]=sp-limit;r[21]=limit;if(sp<limit||sp-limit<4096){r[3]++;return r[3];}}')
    text=text.replace('CreateThread(0,0,worker,','CreateThread(0,65536,worker,')
    anchor='GetWindowsDirectoryA(windows,260);boot_state(windows[0]);';assert text.count(anchor)==1
    text=text.replace(anchor,'{DWORD sp,limit;__asm__ volatile("movl %%esp,%0;movl %%fs:8,%1":"=r"(sp),"=r"(limit));v66_rows[0][24]=sp-limit;v66_rows[0][25]=limit;if(sp<limit||sp-limit<4096)failures++;}\n    '+anchor)
    source.write_text(text)
    prior['arguments'].extend(['-Xlinker','--stack','-Xlinker','2097152,65536']);prior['stack_contract']='This consumer and its workers commit64KiB; record current TEB stack-limit margin >=4096 before workload. No arbitrary overflow/other caller claim.'
    (folder/'build.json').write_text(json.dumps(prior,indent=2));rebuild_campaign_v67.main('crypto-public','committed-stack-r4')

if __name__=='__main__':main()
