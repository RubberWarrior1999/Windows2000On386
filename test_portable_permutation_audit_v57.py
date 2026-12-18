"""Permanent local-discovery tests; no substitution approval from a byte match."""
import argparse,json,tempfile,hashlib
from pathlib import Path
from test_portable_division_audit_v57 import pe,ne
import portable_permutation_audit_v57 as audit

def run(output):
    output=Path(output);output.mkdir(parents=True,exist_ok=True);rows=[]
    # Dead ESI is overwritten before a read or memory/exception observation.
    for name,blob in [('PE32',pe(bytes.fromhex('8bf08bc38bdebe000000000fc101c3'))),('NE16',ne(bytes.fromhex('8bf08bc38bdebe0000c3')))]:
        with tempfile.TemporaryDirectory(prefix='permutation-pilot-') as temp:
            path=Path(temp)/'fixture.bin';path.write_bytes(blob);detours=None
            if name=='PE32':
                detours=Path(temp)/'detours.json';detours.write_text(json.dumps(dict(source_sha256=hashlib.sha256(blob).hexdigest(),atomic_detours=[dict(site=0x100b,helper=0x2000,operation='xadd',activation='conditional-original-opcode',original_hex='0fc101',segment=None)])))
            result=audit.run(path,output/(name+'.json'),detours)
            assert any(x['start']==(0x1000 if name=='PE32' else 0) and x['dead_temporary']=='esi' for x in result['candidates'])
            if name=='PE32':assert result['priority_counts'].get('LOCAL_ATOMIC_DETOUR_FUNCTION',0)>0
            rows.append(dict(name=name,status='PASS'))
    with tempfile.TemporaryDirectory(prefix='permutation-reject-') as temp:
        path=Path(temp)/'fixture.bin';path.write_bytes(pe(bytes.fromhex('8bf08bc38bde8906be00000000c3')))
        result=audit.run(path,output/'memory-before-temporary-kill.json');assert not result['candidates'];rows.append(dict(name='memory-before-temp-kill-rejected',status='PASS'))
    (output/'tests.json').write_text(json.dumps(dict(status='PASS',cases=rows,certified_free_bytes=0),indent=2),encoding='utf-8')
    print('PERMUTATION AUDITOR PASS',len(rows),flush=True)
if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--output',required=True);run(parser.parse_args().output)
