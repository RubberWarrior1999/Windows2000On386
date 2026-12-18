"""Bind structural IDE evidence to compiled callback and table references."""
import json,re,struct
from perf_storage_v59 import R,OUT,sha
from recover_windows_v57x import NT4
from portable_arithmetic_proofs_v56 import dependency

def main():
    case=OUT/'windows/dx2-4dps-observe-ports-r3';source=case/'IDE-stop.json';e=json.loads(source.read_text())
    exe=NT4/'emulator52/86Box.exe';assert sha(exe)==e['executable_SHA256'];pe=dependency('pefile').PE(str(exe));cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);md.detail=True
    targets={a['table_RVA'] for a in e['coherent_full_port_tables']};references=[]
    for section in pe.sections:
        if not section.Characteristics&0x20000000:continue
        blob=section.get_data();base=section.VirtualAddress
        for match in re.finditer(rb'[\x48-\x4f]\x8d',blob):
            at=match.start()
            if at+7>len(blob) or blob[at+2]&0xc7!=5:continue
            target=base+at+7+struct.unpack_from('<i',blob,at+3)[0]
            if target not in targets:continue
            ops=list(md.disasm(blob[at:at+80],base+at));references.append(dict(table_RVA=target,code_RVA=base+at,instructions=[dict(RVA=i.address,bytes=i.bytes.hex(),text=i.mnemonic+' '+i.op_str) for i in ops]))
    callbacks=[]
    for address in sorted({n['callback_RVAs'][0] for b in e['boards'] for n in b['nodes'].values()}):
        ops=list(md.disasm(pe.get_data(address,160),address));callbacks.append(dict(RVA=address,instructions=[dict(RVA=i.address,bytes=i.bytes.hex(),text=i.mnemonic+' '+i.op_str) for i in ops]))
    normalized=[]
    for b in e['boards']:
        normalized.append(dict(port=hex(b['port']),control=hex(b['control']),irq=b['irq'],devctl=b['devctl'],drives=[dict(channel=d['channel'],type=d['type'],geometry=dict(cylinders=d['CHS'][0],heads=d['CHS'][2],sectors=d['CHS'][1]),command=d['command'],taskfile=d['taskfile']) for d in b['drives']]))
    report=dict(status='COMPILED_REFERENCES_RECORDED_NOT_COMPLETE_ABI_PROOF',source_SHA256=sha(source),executable_SHA256=sha(exe),table_RVAs=sorted(targets),compiled_references=references,callback_prefixes=callbacks,normalized_boards=normalized,legacy_CHS_field_order='The source fields read at offsets 68/72/76 are tracks,spt,hpc; normalized geometry above is cylinders,heads,sectors.',PnP_resources_certified=False,IRQ_delivery_certified=False,all_structure_offsets_compiled_proved=False,guest_writes=False)
    p=case/'IDE-compiled-bindings.json';assert not p.exists();p.write_text(json.dumps(report,indent=2));print('IDE compiled references',len(references),'tables',len(targets))

if __name__=='__main__':main()
