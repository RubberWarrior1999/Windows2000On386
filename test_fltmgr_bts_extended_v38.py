"""Additional original-PUSH fault and current boot-detoured CAS comparisons."""
import json,random,collections
from pathlib import Path
from test_fltmgr_bts_v38 import *


def main():
    parent=json.loads((R/'reports/iteration38-fltmgr-bts-tests.json').read_text())
    assert parent['status']=='PASS' and parent['sha256']==M['sha256']
    counts=collections.Counter();faults=[];costs=[]
    for kernel in M['accepted_kernels']:
        for base in (M['original_base'],0xfc400000):
            for runtime in (False,True):
                for seed in (0,1,6,7):
                    old=function(base,kernel,0x80400000,seed,False,'stack_guard_push',runtime_kernel=runtime)
                    new=function(base,kernel,0x80400000,seed,True,'stack_guard_push',runtime_kernel=runtime)
                    assert old['faults']==new['faults'] and old['memory']==new['memory']
                    assert old['faults'][0]['eip']==base+PLAN['original_push_rva']
                    faults.append(dict(kernel=kernel['name'],base=hex(base),runtime_kernel=runtime,context=old['faults'][0]));counts['original_push_fault']+=1
            for race in (False,True):
                for seed in range(32):
                    value=random.Random(seed+739).getrandbits(32)
                    old=function(base,kernel,0x80400000,seed,False,race=race,runtime_kernel=True,operand_override=value)
                    new=function(base,kernel,0x80400000,seed,True,race=race,runtime_kernel=True,operand_override=value)
                    assert old['loop']==new['loop'] and old['finished']==new['finished']
                    assert old['memory']==new['memory']
                    if seed<2:costs.append(dict(kernel=kernel['name'],base=hex(base),race=race,seed=seed,current_runtime_helper=old['steps'],guarded_bts=new['steps']))
                    counts['current_runtime_CAS_and_random_DWORD']+=1
        print(kernel['name'],'original PUSH fault and boot-detoured CAS comparisons PASS',flush=True)
    result=dict(status='PASS',cases=sum(counts.values()),by_category=dict(counts),sha256=M['sha256'],
        original_PUSH_fault_contexts=faults,current_runtime_instruction_counts_not_cycles=costs,
        live_boot_tested=False,vm_modified=False,limits=M['limits'])
    (R/'reports/iteration38-fltmgr-bts-extended-tests.json').write_text(json.dumps(result,indent=2)+'\n')
    print('PASS',result['cases'],dict(counts),flush=True)


if __name__=='__main__':main()
