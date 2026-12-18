"""Synthetic parser regressions only; these are never native evidence."""
from analyze_native_batch_v66 import *

def h(n):return f'0x{n:08x}'
def main():
    regressions=[]
    com='BINDING_PASS\r\nBEFORE'+' '+(' '.join([h(0)]*110))+'\r\n'
    for i in range(8):com+='OBJECT '+h(i)+' CREATE '+h(0)+' QI '+h(0)+' IDENTITY '+h(1)+' Q_RELEASE '+h(1024)+' ADDREF '+h(777)+' PAIR_RELEASE '+h(12)+' FINAL_RELEASE '+h(0)+'\r\n'
    com+='SNAPSHOT '+' '.join([h(0)]*110)+'\r\nAFTER '+' '.join([h(0)]*110)+'\r\nENUM_END '+h(259)+'\r\nCLASSES '+h(1)+' OBJECTS '+h(8)+'\r\nCAN_UNLOAD '+h(1)+'\r\nMODULE_HELD_UNTIL_PROCESS_EXIT\r\nFAILURES '+h(0)+'\r\nCOMPLETE\r\n';assert check_com(com)['passed']
    for label,bad in [('COM_IDENTITY',com.replace('IDENTITY '+h(1),'IDENTITY '+h(0),1)),('COM_ENUM',com.replace('ENUM_END '+h(259),'ENUM_END '+h(5))),('COM_COMPLETE_ONLY','\r\nCOMPLETE\r\n')]:assert not check_com(bad)['passed'];regressions.append(label)
    mm='';seeds=[0,0x7fffffff,0xffffffff,0x10203040]
    for mode in range(6):
        for seed in range(4):
            for variant in range(2):mm+=('MM62COW' if mode==5 else 'MM62')+' variant '+h(variant)+' mode '+h(mode)+' seed '+h(seed)+' value '+h((seeds[seed]+(7 if mode==4 else 1))&0xffffffff)+' shared '+h(seeds[seed] if mode==5 else 0)+' events '+h(1 if mode in (1,2,3) else 0)+' state '+' '.join(h(i) for i in range(9))+'\r\n'
    mm+='MM62 FAILURES '+h(0)+'\r\nMM62 COMPLETE\r\n';assert check_mm(mm)['passed']
    for label,bad in [('MM_COMPLETE_ONLY','MM62 COMPLETE\r\n'),('MM_FULL_GPR',mm.replace('state '+h(0),'state '+h(99),1)),('MM_FAILURE_COUNTER',mm.replace('MM62 FAILURES '+h(0),'MM62 FAILURES '+h(1)))]:assert not check_mm(bad)['passed'];regressions.append(label)
    import arithmetic100_v66 as A
    time='SOURCE_TEXT_BIND_PASS '+h(100)+'\r\nSOURCE_TEXT_RESTORED_PASS '+h(100)+'\r\n'
    for name,value in {'NORMAL_CASES_PER_VARIANT':248,'NORMAL_FAILURES_TOTAL':0,'FAULT_CASES':12,'COW_VARIANTS_COMPLETED':2,'CONCURRENT_API_CALLS':4096,'FAILURES':0}.items():time+=name+' '+h(value)+'\r\n'
    for mode in range(6):
        for variant in range(2):time+='FAULT mode '+h(mode)+' variant '+h(variant)+' events '+h(1)+'\r\nCONTEXT '+' '.join(h(i) for i in range(13))+'\r\n'
    for variant,body in enumerate([A.OLD,A.NEW]):time+='STEP variant '+h(variant)+' events '+h(120)+' ROI '+' '.join(h(i.address) for i in A.decoded(body)[1])+'\r\nHW_BREAK variant '+h(variant)+' hits '+h(1)+' RVA '+h(A.RVA)+' DR6 '+h(1)+' DR7 '+h(0)+' EFLAGS '+h(0x10202)+'\r\n'
    for variant in [0,1,1,0,1,0,0,1]:time+='PERF variant '+h(variant)+' iterations '+h(1000000)+' milliseconds '+h(10)+'\r\n'
    time+='\r\nCOMPLETE\r\n';assert check_time(time)['passed']
    for label,bad in [('TIME_COMPLETE_ONLY','\r\nCOMPLETE\r\n'),('TIME_EXCEPTION_GPR',time.replace('CONTEXT '+h(0),'CONTEXT '+h(99),1)),('TIME_BREAKPOINT',time.replace('hits '+h(1),'hits '+h(0),1)),('TIME_FAILURE_COUNTER',time.replace('\r\nFAILURES '+h(0),'\r\nFAILURES '+h(1)))]:assert not check_time(bad)['passed'];regressions.append(label)
    save('Windows/native-batch/admission-parser-regressions.json',dict(synthetic_only=True,not_Windows_evidence=True,positive_framing_cases=3,rejected_regressions=regressions,complete_alone_insufficient=True,COM_refcounts_diagnostic_only=True));print('Admission parser PASS3 synthetic framing and',len(regressions),'negative controls; not native evidence',flush=True)

if __name__=='__main__':main()
