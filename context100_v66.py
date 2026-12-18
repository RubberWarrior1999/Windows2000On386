"""Public time-conversion ingress for the exact Server NTDLL source."""
from v66_common import *
import arithmetic100_v66 as A
from context365_v66 import audit
from seven_decisions_v66 import local_function

def main():
    row=audit(A,A.FUNCTION,A.END,'100');pe=A.D.pefile.PE(str(A.SOURCE));cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    exports={e.name.decode():e.address for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name and not e.forwarder};root=exports['RtlTimeToTimeFields'];queue=[root];seen=set();tree=[]
    while queue and len(seen)<64:
        entry=queue.pop()
        if entry in seen:continue
        seen.add(entry);body=local_function(pe,md,cs,entry,set(exports.values()));tree.append(body)
        for call in body['calls']:
            if call['target'] is not None:queue.append(call['target'])
    assert any(body['start']==A.FUNCTION for body in tree),'Public time API did not reach arithmetic helper'
    save('arithmetic/100-public-API.json',dict(source_sha256=A.SOURCE_SHA,API='RtlTimeToTimeFields',API_RVA=root,tree=tree,pending=queue,complete_direct_callee_set=not queue,indirect_calls_or_jumps=[dict(function=b['start'],indirect=b['indirect'],indirect_calls=[c for c in b['calls'] if c['target'] is None]) for b in tree if b['indirect'] or any(c['target'] is None for c in b['calls'])],host_load_observed=False,scope='Fresh bounded call tree; no actual load inferred from exports or import absence'))
    print('RtlTimeToTimeFields',hex(root),'direct functions',len(tree),'pending',len(queue),flush=True)

if __name__=='__main__':main()
