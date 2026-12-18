"""Bounded return-map applicability check, with no DLL or VM modification."""
import hashlib
import importlib
import json
import struct
import time
from pathlib import Path
from portable_arithmetic_proofs_v56 import dependency
from recover_windows_v57x import FAT16
from v67_common import BASE,OUT,admit,sha


def main():
    folder=OUT/'msvcrt-return-map-bridge-r2';assert not folder.exists();admit(1<<20);folder.mkdir()
    prior=json.loads((OUT/'msvcrt-r2/build.json').read_text())['extra_files'][:2]
    images=[]
    fs=FAT16(BASE/'disk.img')
    try:installed=fs.content('/WINNT.1/SYSTEM32/MSVCRT.DLL')
    finally:fs.close()
    digest=hashlib.sha256(installed).hexdigest()
    assert digest=='0a94de325d750e80463ea40e2731177f0f192fd1d7ce5807b185bb34f62af3f3'
    images.append(dict(name='installed',raw=installed,SHA256=digest,RVA=0x1f14))
    for index,item in enumerate(prior):
        assert sha(item['source'])==item['SHA256']
        images.append(dict(name='private-original' if index==0 else 'private-alternative',
                           raw=Path(item['source']).read_bytes(),SHA256=item['SHA256'],RVA=0x40dc))
    uc=dependency('unicorn');x=importlib.import_module('unicorn.x86_const');pefile=dependency('pefile')
    contexts=[];registers=[x.UC_X86_REG_EAX,x.UC_X86_REG_EBX,x.UC_X86_REG_ECX,x.UC_X86_REG_EDX,
                         x.UC_X86_REG_ESI,x.UC_X86_REG_EDI,x.UC_X86_REG_EBP]
    initial=[0x11112222,0x22334455,0x33445566,0x44556677,0x55667788,0x66778899,0x778899aa]
    for image in images:
        pe=pefile.PE(data=image['raw']);base=pe.OPTIONAL_HEADER.ImageBase;data=pe.get_memory_mapped_image()
        m=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_32);size=(len(data)+4095)&~4095
        m.mem_map(base,size);m.mem_write(base,data);m.mem_protect(base,size,uc.UC_PROT_READ|uc.UC_PROT_EXEC)
        m.mem_map(0x1000000,0x20000);m.mem_map(0x2000000,4096)
        contexts.append((m,base+image['RVA']))
    totals=[0,0];examples=[];streams=[hashlib.sha256() for _ in images];completed=0
    result=dict(status='PARTIAL_NOT_AN_ADMISSION',images=[{k:v for k,v in im.items() if k!='raw'} for im in images],
                counterexamples=examples,all_65536_inputs_completed=False,VM_started=False,DLLs_modified=False,
                actual_API_cost_or_x87_hardware_behavior_measured=False,upper16_symbolic_proof=False,
                full_register_flags_or_caller_contract_closed=False,system_integration_admitted=False)
    def save():
        result.update(completed_low16_inputs=completed,installed_vs_private_original_mismatches=totals[0],
                      installed_vs_private_alternative_mismatches=totals[1],
                      ordered_return_stream_SHA256=[s.hexdigest() for s in streams])
        (folder/'result.json').write_text(json.dumps(result,indent=2))
    began=time.monotonic()
    try:
        for control in range(65536):
            outputs=[]
            for index,(m,entry) in enumerate(contexts):
                for reg,value in zip(registers,initial):m.reg_write(reg,value)
                stack=0x1010000;m.reg_write(x.UC_X86_REG_ESP,stack);m.reg_write(x.UC_X86_REG_EFLAGS,0x202)
                m.mem_write(stack,struct.pack('<2I',0x2000000,control));m.emu_start(entry,0x2000000,count=1000)
                assert m.reg_read(x.UC_X86_REG_EIP)==0x2000000,'Helper did not reach the declared return sentinel'
                assert m.reg_read(x.UC_X86_REG_ESP)==stack+4,'Unexpected calling convention'
                value=m.reg_read(x.UC_X86_REG_EAX)&0xffffffff;outputs.append(value);streams[index].update(struct.pack('<I',value))
            different=False
            for index in range(2):
                if outputs[0]!=outputs[index+1]:totals[index]+=1;different=True
            if different and len(examples)<32:examples.append(dict(input_low16=control,installed=outputs[0],private_original=outputs[1],private_alternative=outputs[2]))
            completed=control+1
            if completed%4096==0:save()
        result.update(status='LOW16_RETURN_MAP_APPLICABILITY_EQUAL' if not any(totals) else 'RETURN_MAP_DIFFERENCE_REJECTS_DIRECT_PROOF_TRANSFER',
                      all_65536_inputs_completed=True,elapsed_host_seconds=time.monotonic()-began,
                      scope='Only return EAX for zero-extended16bit arguments on exact images. This does not prove upper16 independence, nonvolatile registers, flags, all entries, public API behavior, cost or admission. Private run08 performance rejection remains in force.')
        save();print(result['status'],totals,flush=True)
    except BaseException as error:
        result['error']=repr(error);result['elapsed_host_seconds']=time.monotonic()-began;save();raise
    return result


if __name__=='__main__':main()
