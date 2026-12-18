"""Make a hash-bound local detour adapter; no coordinates travel to other projects."""
import performance_v57 as p
from portable_arithmetic_proofs_v56 import dependency
import portable_permutation_audit_v57 as audit

def main():
    manifest=p.read(p.R/'installer-v41/ntoskrnl.exe.manifest.json');source=p.read(p.O/'arithmetic-components.json')['kernels'][0]['source']
    assert p.sha(source)==manifest['output_sha256'];pe=dependency('pefile').PE(source,fast_load=True);cs=dependency('capstone');md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    data=open(source,'rb').read();sites=[];unclassified=[]
    for site in manifest['direct_privileged_backend']['selected']:
        at=site['rva'];offset=pe.get_offset_from_rva(at);i=next(md.disasm(data[offset:offset+15],at,count=1),None)
        if i and ('xadd' in i.mnemonic or 'cmpxchg' in i.mnemonic):activation='conditional-original-opcode'
        elif i and i.mnemonic=='jmp' and i.operands[0].type==2 and i.operands[0].imm==site['thunk_rva']:activation='static-JMP'
        else:unclassified.append(at);continue
        sites.append(dict(site=at,helper=site['thunk_rva'],operation=i.mnemonic,activation=activation,original_hex=bytes(i.bytes).hex(),segment=None))
    output=p.O/'local-atomic-detours.json';p.dump(output,dict(source_sha256=manifest['output_sha256'],atomic_detours=sites,unclassified_omitted=unclassified,
        authority_manifest=str(p.R/'installer-v41/ntoskrnl.exe.manifest.json'),authority_sha256=p.sha(p.R/'installer-v41/ntoskrnl.exe.manifest.json')))
    audit.run(source,p.O/'permutation-pilot-Windows2000-kernel.json',output)
if __name__=='__main__':main()
