"""A raw opcode match after an installed unconditional branch is not a live-path witness."""
from pathlib import Path
import json,hashlib,struct,collections
HERE=Path(__file__).resolve().parent
def main():
    assert __debug__
    raw=(HERE/'ram.json').read_bytes();d=json.loads(raw)
    data=[];per_capture={k:collections.Counter() for k in d['samples']};all_checked=0
    for b in d['blocks']:
        if 'branch' not in b:continue
        old=bytes.fromhex(b['original']);jump=bytes.fromhex(b['branch'])
        assert jump[0]==0xe9 and b['rva']+5+struct.unpack_from('<i',jump,1)[0]==b['thunk']
        assert jump[5:]==b'\x90'*(len(jump)-5)
        tail=old[len(jump):];seen=[]
        for k,state in b['states'].items():
            if state['state']!='branch_prefix':continue
            actual=bytes.fromhex(state['actual'])
            assert actual==jump+tail,(hex(b['rva']),old.hex(),jump.hex(),actual.hex())
            seen.append(k);per_capture[k]['full_window']+=1;all_checked+=1
            if tail:per_capture[k]['preserved_suffix']+=1
        if tail:
            residual=[i for i in b['opcode_rvas'] if b['rva']+len(jump)<=i<b['rva']+len(old)]
            data.append(dict(window=b['rva'],original=old.hex(),branch=jump.hex(),tail=tail.hex(),intact_opcode_starts=residual,visible=seen,entries=b['v64_entry_pair']))
    assert len(data)==105
    obs=[r for r in data if r['visible']];pending=[r for r in obs if r['intact_opcode_starts']]
    summary=dict(full_windows=all_checked,short_patches=len(data),seen=len(obs),residual_sites=sum(len(r['intact_opcode_starts']) for r in pending),residual_helper_hits=sum(any(r['entries']) for r in pending),by_capture=per_capture)
    print(summary,flush=True)
    out=dict(summary=summary,records=data,ram_file_SHA256=hashlib.sha256(raw).hexdigest())
    path=HERE/'windows.json';payload=(json.dumps(out,indent=1,sort_keys=True)+'\n').encode()
    if path.exists():assert path.read_bytes()==payload
    else:path.write_bytes(payload)
if __name__=='__main__':main()
