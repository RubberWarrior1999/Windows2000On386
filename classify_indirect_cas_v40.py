"""Explicit per-site semantic obligations for exactly the 40 v39 discoveries."""
import json,csv,collections
import direct_386_backend as d
R=d.R;O=R/'reports/indirect-cas-v40'


def main():
    targets=json.loads((O/'targets.json').read_text());sem={}
    def add(module,sites,kind,expression,predicate,decision,blockers):
        for at in sites:
            key=(module,at);assert key not in sem
            sem[key]=dict(kind=kind,desired_expression=expression,path_predicate=predicate,decision=decision,remaining_obligations=blockers)
    conditional='Retain conditional CAS'
    add('usbcamd.sys',[0x3d1c], 'state transition','2','expected == 0',conditional,['BTS bit 1 would turn state 1 into 3; CAS leaves it unchanged'])
    add('usbcamd.sys',[0x3d6f], 'state transition','0','expected == 2',conditional,['BTR bit 1 would turn state 3 into 1; CAS leaves it unchanged'])
    add('fltmgr.sys',[0x9053,0x929e,0x92b8],'tagged-state acquisition','2','expected == 0',conditional,
        ['Other states include counts/tagged waiter pointers; no closed binary-state invariant','Existing failure paths wait or inspect the returned full old word'])
    add('fltmgr.sys',[0x9093,0x910d,0x1b272],'waiter publication','tagged stack descriptor address','expected == previously observed state',conditional,
        ['Desired pointer is not a fixed scalar across invocations','Waiter initialization and wake/wait paths are part of the protocol','Unconditional XCHG could replace another thread descriptor'])
    add('fltmgr.sys',[0x90d2],'tagged counter','observed + 4','low two observed bits == 0','Retain guarded counter CAS',
        ['A concurrent transition to a tagged pointer must restart the predicate, not add to that pointer','Full old word and waiter paths remain observable'])
    add('fltmgr.sys',[0xfc70],'pure bit-clear retry','observed & ~2','CAS result equals stack-local expected; retry otherwise','Validated guarded LOCK BTR bit 1',
        ['Live ESI must match guarded CAS import','Comparator store admitted only in the same writable ordinary-RAM stack page above the pushed comparand','Target/comparator alias must retain original possibly nonterminating behavior','Original faults and all registers/flags tested on cold paths'])
    add('mrxsmb.sys',[0x4047],'atomic compare/probe','same as expected ESI','return full old word; branch on equality','Retain atomic probe CAS',
        ['LOCK OR 0 does not return the complete old DWORD','MOV would remove write-access/fault and locked-RMW semantics'])
    add('mrxsmb.sys',[0x407d],'constant-write convergence loop','0xDDDDDDDD','loop terminates when returned old word equals desired constant','XCHG semantic candidate; placement/fault proof pending',
        ['Exit EAX and EBX are the constant, not the first XCHG old value','Register-only prefix after original PUSH is only four bytes','Moving the original PUSH into a detour would change its fault PC/context; no release patch'])
    add('mrxsmb.sys',[0xbd1f],'state transition','1','expected == 0',conditional,['No proof of only 0/1 values; BTS would modify other states','Return discarded does not make the conditional write unconditional'])
    add('ndisuio.sys',[0x441],'pointer removal','0','current pointer must equal ESI',conditional,['XCHG 0 could erase a different pending request pointer'])
    add('srv.sys',[0x6d57,0x6d75],'state transition','0','expected == 1',conditional,['BTR 0 changes other words, e.g. 3 to 2; binary-state invariant/fault proof missing'])
    add('acpi.sys',[0x216c,0x52a7],'state transition and callback','1','expected EAX obtained by preceding state/lookup operation',conditional,
        ['Old state controls callbacks and success handling','Expected value is not globally fixed; unconditional XCHG changes the protocol'])
    add('basecsp.dll',[0xa6cb],'recursive owner lock','TIB.StackBase token in EBX','expected == 0; old owner equal to EBX is a recursive acquisition',conditional,
        ['FS:[0x18] then [TIB+4] supplies the owner token, not constant 1','XCHG could overwrite a different thread owner; sleep/recursive-owner paths must be retained'])
    add('basecsp.dll',[0xa780],'shared owner-field state transition','1','expected == 0; sleep/retry on failure',conditional,
        ['Same global 0x415A7C is also written with the TIB.StackBase owner token at 0xA6CB','Closed binary-state hypothesis is disproved by another writer in this exact function; no unconditional XCHG'])
    add('dxmrtp.dll',[0x18f25,0x1904a],'atomic zero probe','0','expected == 0; repeat read/wait while nonzero','Zero-test opportunity; retain CAS',
        ['LOCK OR 0 can report zero but cannot supply the original full old EAX','Register/fault observers and the surrounding timed waits need caller-specific proof'])
    add('es.dll',[0x1ea32],'bounded packed counter','observed + 1','observed < 0x3FF','Retain guarded counter CAS',
        ['After a race, the 0x3FF boundary must be re-evaluated; blind INC can carry into another field'])
    add('es.dll',[0x1ea8a],'packed waiter counter','observed + 0x1000','preceding low-field and waiter-count predicates','Retain guarded counter CAS',
        ['Path and field limits must be recomputed after a failed CAS; not an unconditional ADD'])
    add('es.dll',[0x1ebd5],'exclusive-state acquisition','0x400','observed == 0',conditional,['BTS 10 would modify nonzero states which CAS must leave untouched'])
    add('es.dll',[0x1ec0c],'packed high waiter counter','observed + 0x400000','high field not saturated and associated waiter predicates','Retain guarded counter CAS',
        ['A concurrent saturation/state transition must restart the predicate; native ADD alone can overflow a field'])
    add('es.dll',[0x1ee4b],'conditional last-reader release','0','observed == 1',conditional,['Other states require the surrounding release/wakeup protocol'])
    add('es.dll',[0x1ee65],'packed reader decrement','observed - 1','(observed & 0x3FF) > 1','Retain guarded counter CAS',
        ['A race to last-reader state requires a different wakeup path; DEC alone cannot choose it','Full old state must correspond to the successful update'])
    add('es.dll',[0x1eeac],'multi-field handoff','observed - 0x3FFC01','preceding last-reader/waiter predicates','Retain multi-field CAS',
        ['Cross-field transfer and following wakeup use the successful old state; raw SUB is not a complete equivalent'])
    add('es.dll',[0x1f064],'conditional exclusive release','0','observed == 0x400',conditional,['BTR 10 would also change states with additional reader/waiter fields'])
    add('es.dll',[0x1f097],'multi-field promotion','observed - (((observed >> 12) & 0x3FF) * 0xFFF) - 0x400','reader and waiter fields select promotion','Retain multi-field CAS',
        ['Desired value depends on multiple fields of the same successful snapshot; not a fixed LOCK arithmetic operand'])
    add('es.dll',[0x1f0c6],'packed waiter release','observed - 0x400000','(observed & 0xFFC00000) != 0','Retain guarded counter CAS',
        ['Races can change field eligibility and required wakeups; need a full protocol proof'])
    add('ifsutil.dll',[0x21f3,0x2207],'test-and-set wait loop','1','expected == 0; waits/retries on failure','Binary-lock XCHG opportunity; invariant/fault proof pending',
        ['Prove closed set {0,1} for each indexed object/lock and every writer','Keep waiting side effects and original user-mode fault contexts'])
    add('msafd.dll',[0x2f7f,0x2fab],'positive reference count','observed + 1','observed > 0','Retain guarded counter CAS',
        ['If another thread drops count to zero, retry must leave the increment path rather than resurrect it with INC'])
    add('ole32.dll',[0xbcb94],'publish allocated pointer','new allocation','expected == 0',conditional,
        ['A losing thread releases its own allocation; XCHG would replace the winning pointer and change ownership'])
    add('rpcss.dll',[0x2ebc3],'publish allocated pointer','new allocation','expected == 0',conditional,
        ['Same publication/loser-release obligation as OLE32; not an unconditional exchange'])
    add('qmgr.dll',[0x188b1],'atomic zero probe','0','expected == 0; waits/retries on nonzero','Zero-test opportunity; retain CAS',
        ['Native OR 0 supplies zero flags, not full EAX/ECX/EDX and original fault context','Surrounding sleep/event side effects cannot be dropped'])
    add('ulib.dll',[0x8f78],'test-and-set wait loop','1','expected == 0; wait/retry on failure','Binary-lock XCHG opportunity; invariant/fault proof pending',
        ['Requires closed binary-state invariant for the object field, complete outputs and original faults'])
    rows=[]
    for t in targets['sites_reviewed']:
        key=(t['module'],t['rva']);assert key in sem
        a=t['analysis'];assert a and a['target_is_single_CAS_import'] and not a['overlapping_decodes'] and not a['unmodeled_edges']
        rows.append(dict(module=t['module'],rva=t['rva'],source=t['source'],sha256=t['sha256'],root_rva=a['root_rva'],
            target=a['alias_values'][0],root_evidence=a['root_evidence'],**sem[key]))
    assert len(rows)==len(sem)==40
    report=dict(status='FORTY_SITES_CLASSIFIED',sites=40,source_images=targets['source_images'],
        by_decision=dict(collections.Counter(x['decision'] for x in rows)),sites_reviewed=rows,
        target_resolution_scope='All 40 resolve to a single CAS import in recovered normal function CFGs; standard nonvolatile-register ABI, stable IAT and normal entry assumed',
        kernel_calls=sum(x['target'][1]=='ntoskrnl.exe' for x in rows),user_calls=sum(x['target'][1]=='kernel32.dll' for x in rows),
        note='These are optimization candidates, not evidence of new failing instructions. Kernel import calls already use the shared boot-selected 386 CAS backend.',
        vm_modified=False,iso_modified=False)
    (O/'semantics.json').write_text(json.dumps(report,indent=2)+'\n')
    with (O/'forty-sites.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.writer(f);w.writerow(['module','RVA','function_root_RVA','provider','operation','desired','predicate','decision','remaining_proof','sha256'])
        for x in rows:w.writerow([x['module'],hex(x['rva']),hex(x['root_rva']),x['target'][1],x['kind'],x['desired_expression'],x['path_predicate'],x['decision'],'; '.join(x['remaining_obligations']),x['sha256']])
    print(json.dumps({k:report[k] for k in ('sites','source_images','kernel_calls','user_calls','by_decision')},indent=2),flush=True)


if __name__=='__main__':main()
