"""Bind CS base,selector and CR0 to two functions of the exact emulator."""
import json,struct
from perf_storage_v59 import sha


def bind(reader,case=None):
    rows=[]
    for name in ['loadcs','loadcscall']:
        at=reader.symbols[name][0];body=reader.pe.get_data(at,192)
        # Both routines implement the real-mode selector<<4 assignment.
        assert bytes.fromhex('c1e204899304010000') in body
        assert bytes.fromhex('66898b0e010000') in body
        assert bytes.fromhex('f6839401000001') in body
        # RBX is loaded through the CPU-state GOT entry in both routines.
        pos=body.index(bytes.fromhex('488b1d'));rip=reader.preferred+at+pos+7
        slot=rip+struct.unpack_from('<i',body,pos+3)[0]-reader.preferred
        assert reader.pe.get_qword_at_rva(slot)==reader.preferred+reader.symbols['cpu_state'][0]
        rows.append(dict(function=name,RVA=at,bytes=body.hex()))
    result=dict(exe_SHA256=sha(reader.exe),CS_base=0x104,CS_selector=0x10e,CR0=0x194,derivation=rows,
                rule='Verified CPU-state GOT pointer; two selector<<4 stores establish CS base; selector store and CR0PE test agree')
    if case is not None:(case/'cpu-segment-binary-layout.json').write_text(json.dumps(result,indent=2))
    return result
