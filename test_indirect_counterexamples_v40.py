"""Executable CPL3 counterexamples to tempting unguarded replacements."""
import json
import direct_386_backend as d
from test_cas_exclusions_v39 import execute


def main():
    cases=[('BASECSP 0xA6CB owner token',0,0x70000000,'mov eax,0x70000000; xchg [edi],eax',(0,1,0x70000000,0x71000000)),
        ('BASECSP 0xA780 shared owner field',0,1,'mov eax,1; xchg [edi],eax',(0,1,0x70000000,0x71000000)),
        ('MSAFD positive refcount 0x2F7F/0x2FAB',1,2,'lock inc dword ptr [edi]',(0,1,2,0xffffffff)),
        ('ES 0x1EA32 low-field saturation',0x3fe,0x3ff,'lock inc dword ptr [edi]',(0x3fe,0x3ff,0x400,0xffffffff)),
        ('ES 0x1EBD5 exclusive acquisition',0,0x400,'lock bts dword ptr [edi],10',(0,1,0x400,0x401)),
        ('FLTMGR 0x90D2 tagged-state increment',4,8,'lock add dword ptr [edi],4',(4,0x12345,1,0xffffffff)),
        ('NDISUIO 0x441 pointer removal',0x50000100,0,'xor eax,eax; xchg [edi],eax',(0x50000100,0x50000200,0,1))]
    rows=[];count=0
    for name,expected,desired,candidate,states in cases:
        failures=[]
        for actual in states:
            for flags in (0x202,0xed7):
                ref=execute(f'mov eax,{expected}; mov edx,{desired}; lock cmpxchg dword ptr [edi],edx',actual,flags)
                new=execute(candidate,actual,flags);count+=1
                if ref['memory']!=new['memory']:failures.append(dict(actual=actual,expected=expected,desired=desired,reference=ref,unguarded_candidate=new))
        assert failures,name
        rows.append(dict(site=name,naive_replacement=candidate,memory_counterexamples=failures))
    report=dict(status='PASS_UNGUARDED_REPLACEMENTS_REJECTED',comparisons=count,examples=rows,actual_CPL3=True,
        scope='Rejects direct replacement of these conditional sites. A separately proved whole-protocol transform is not ruled out.',
        basecsp_closed_binary_state_disproved_by_exact_TIB_owner_writer=True,vm_modified=False,iso_modified=False)
    (d.R/'reports/indirect-cas-v40/conditional-counterexamples.json').write_text(json.dumps(report,indent=2)+'\n')
    print('PASS',count,'conditional-site counterexample comparisons',flush=True)


if __name__=='__main__':main()
