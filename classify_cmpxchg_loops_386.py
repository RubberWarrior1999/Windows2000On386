"""Record reviewed CAS-loop semantics and counterexamples to bare INC/ADD."""
import json,collections
from pathlib import Path
import direct_386_backend as d
R=d.R;path=R/'reports/cmpxchg-arithmetic-loop-audit.json';report=json.loads(path.read_text())
conditional={
 'nwlnkfwd.sys':{0x6261:'old >= 0',0x633f:'old >= 0',0x6961:'old >= EBX',0x6c0a:'old >= EDI',0x6c8b:'old >= 0'},
 'afd.sys':{0x57a:'old > 0',0x5ba:'old > 0',0x103fd:'old != 0',0x12a44:'old != 0'},
 'ntoskrnl.exe':{0x4ea91:'retain nonzero-reference acquisition and zero-on-retry failure'},
 'ntkrnlmp.exe':{0x51793:'retain nonzero-reference acquisition and zero-on-retry failure'}}
for row in report['loops']:
    name=row['module'];at=row['cmp_rva'];predicate=conditional.get(name,{}).get(at)
    if predicate:
        row.update(classification='conditional_increment',predicate=predicate,desired='old + 1, only on the admitted path',
                   reason='Bare LOCK INC would remove a liveness/sentinel/threshold condition; returned old/new registers and stack locals also need preservation')
    elif name=='afd.sys' and at==0x5564:
        row.update(classification='saturating_subtraction_and_side_effects',reason='Computes max(old-request,0), tracks remainder and may call another routine; plain LOCK SUB/ADD changes behavior')
    elif name=='afd.sys' and at==0x55c6:
        row.update(classification='thresholded_addition',reason='Addition is coupled to a threshold recheck and a failure-side-effect call; not an unconditional fetch/add loop')
    elif name=='afd.sys' and at in (0x16799,0x17fba,0x180ff):
        row.update(classification='pointer_exchange',reason='LEA addresses an object field; replacement value comes from another pointer chain, not old +/- delta')
    elif at in (0x5bbd9,0x5e9e5):
        row.update(classification='modulo_10_update',desired='(old + 1) % 10',reason='DIV computes remainder; old=9 must become 0, while INC would produce 10')
    elif at in (0x108bbe,0x10d575):
        row.update(classification='array_search_or_overbroad_linear_span',reason='INC/ADD update a scan index/address, not the CMPXCHG target; one broad candidate crosses a RET and is not a natural arithmetic loop')
    elif at==0x31405:
        row.update(classification='bitmask_object_scan',reason='SHR/LEA advance an object-array scan; CMPXCHG is a zero-to-owner acquisition, not addition')
    else:raise AssertionError((name,hex(at),'Unreviewed loop'))
    row['applied']=False
report.update(review_status='PASS',reviewed_classes=dict(collections.Counter(x['classification'] for x in report['loops'])),
              unconditional_arithmetic_loops_proved=0,conditional_increment_candidates=sum(x['classification']=='conditional_increment' for x in report['loops']),
              direct_cas_preserved='v31 already directly expands validated kernel/driver CMPXCHG sites; their original conditional branches and failed-comparison semantics remain intact',
              next_optimization='A separately verified whole-loop transformation must retain predicates, observations on retry, stack writes, return registers and exit flags; no bare INC/DEC/ADD is approved by this review')
path.write_text(json.dumps(report,indent=2)+'\n');print(report['reviewed_classes'],flush=True)
