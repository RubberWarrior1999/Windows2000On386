"""Audit accumulated KERNEL32 original-vs-native synchronous fault contracts.

v42/v43 encoding tests compare old native versus new native. They do not turn
an older API-level rewrite into an instruction-exception-context proof.
"""
import json,copy
from pathlib import Path
import direct_386_backend as d
from test_equivalent_encodings_v42 import trial
R=d.R;O=R/'reports/reuse-v43'

def main():
    m=json.loads((R/'installer-v43/encodings.json').read_text());rows=[]
    for row in m['modules']:
        if row['module']!='kernel32.dll':continue
        update=row['updates'][0];original=copy.deepcopy(update);original['old_native_bytes']=update['original_bytes']
        for scenario in ('unmapped','readonly','second_readonly'):
            old=trial(row,original,row['original_base'],7,False,scenario,0xfff)
            new=trial(row,update,row['original_base'],7,True,scenario,0xfff)
            equal=old['fault']==new['fault'];differences={}
            if old['fault'] and new['fault']:
                a,b=old['fault'][0],new['fault'][0]
                for key in ('eip','flags','regs'):
                    if a[key]!=b[key]:differences[key]=dict(original=a[key],native=b[key])
            rows.append(dict(module=row['module'],sha256=row['sha256'],scenario=scenario,original_bytes=update['original_bytes'],native_bytes=update['new_native_bytes'],
                bit_identical_fault_context=equal,differences=differences,original_fault=old['fault'],native_fault=new['fault']))
    result=dict(status='LEGACY_CONTEXT_DIFFERENCE_REPRODUCED' if any(not r['bit_identical_fault_context'] for r in rows) else 'NO_DIFFERENCE_IN_TESTED_CASES',
        observations=rows,scope='Unicorn CPL3 fault model; exact hardware/Windows fault behavior still requires guest validation',
        provenance='The native InterlockedExchange rewrite predates v42; v43 selector reuse adds no new hot-path change',
        strict_promotion_gate='Original versus native intermediate fault contexts must be reconstructed or the original #UD fallback retained before promotion under the new strict criterion',
        previous_revisions_unchanged=True,new_patch_applied=False)
    (O/'legacy-fault-contracts.json').write_text(json.dumps(result,indent=2)+'\n');print(result['status'],flush=True)

if __name__=='__main__':main()
