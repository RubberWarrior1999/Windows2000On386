"""Run only our GUI-less regression EXE; preserve native Windows fault evidence."""
import subprocess,json,time,hashlib
import direct_386_backend as d
O=d.R/'reports/exchange-v44'

def main():
    exe=O/'native-pages.exe';assert exe.is_file();assert not (O/'native-pages-result.json').exists();start=time.monotonic()
    process=subprocess.run([str(exe)],cwd=str(O),creationflags=subprocess.CREATE_NO_WINDOW,timeout=90)
    log=(O/'native-pages.txt').read_text();assert 'END FAILURES=0' in log,(process.returncode,log[-2000:]);assert process.returncode==0
    cases=[x for x in log.splitlines() if x.startswith('CASE ')];faults=[x for x in log.splitlines() if x.startswith('FAULT ')];assert len(cases)==84,len(cases)
    result=dict(status='PASS',cases=len(cases),captured_exceptions=len(faults),elapsed_seconds=time.monotonic()-start,exe_sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),
        source=str(d.R/'native_exchange_pages_v44.c'),log=str(O/'native-pages.txt'),UP_and_MP_original_prefix_variants=True,
        native_proposals_tested=['XCHG EAX with MOV EAX,EDX preparation','XCHG EDX preserving EAX, followed by argument reread'],
        real_host_Windows_page_protection=True,absent_pages=True,second_page_boundary=True,real_OS_copy_on_write=True,write_fault_retries=True,
        extra_argument_read_failure_reproduced=True,host_WOW64_not_Windows2000_guest=True,no_performance_claim=True,visible_windows=False,
        verdict='Generic candidates are rejected for strict context preservation; keep original KERNEL32 route')
    (O/'native-pages-result.json').write_text(json.dumps(result,indent=2)+'\n');print('REAL WINDOWS PAGE REGRESSION PASS',len(cases),'cases,',len(faults),'exception frames',flush=True)

if __name__=='__main__':main()
