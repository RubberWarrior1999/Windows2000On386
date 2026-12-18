"""Exact query/guard instructions on five 86Box CPU models, isolated contract ROM."""
import hashlib,inspect,json,struct,sys
from pathlib import Path
from portable_arithmetic_proofs_v56 import dependency
from build_vga_engquery_v57x import OUT
from recover_windows_v57x import R,NT4
sys.path.insert(0,str(NT4))
import boolean_bench_v24 as b
CASES=[(1,0),(2,0),(0,0),(32,0),(255,0),(1,0xc0000001),(1,1)]
PROFILES=b.PROFILES+[dict(name='amd-am5x86-160',machine='486sp3g',family='am5x86',speed=160000000,multi=4,fpu='internal')]
ROM=OUT/'cpu-roms'

def build():
    pe=dependency('pefile');ks=dependency('keystone');assembler=ks.Ks(ks.KS_ARCH_X86,ks.KS_MODE_32)
    manifest=json.loads((OUT/'manifest.json').read_text());win=pe.PE(str(R/'expanded/win32k.sys'));win.relocate_image(0x200000)
    query=win.get_data(0xb24eb,0x55);guard=bytes.fromhex(manifest['stub_hex'])
    zw=bytes(assembler.asm('push ebx; mov ebx,[esp+12]; mov eax,[0x83004]; mov byte ptr [ebx+40],al; mov eax,[0x83000]; inc dword ptr [0x83008]; pop ebx; ret 16',addr=0x40000)[0])
    code='mov ax,16;mov ds,ax;mov es,ax;mov ss,ax;mov fs,ax;mov gs,ax;mov esp,0x90000;cld;mov [0x80008],edx;mov dword ptr [0x80000],0x57e60001;'
    code+='in al,0x92;or al,2;and al,0xfe;out 0x92,al;mov dword ptr [0x70000],0x11223344;mov dword ptr [0x170000],0x55667788;cmp dword ptr [0x70000],0x11223344;je a20ready;'
    code+='a20wait1:in al,0x64;test al,2;jnz a20wait1;mov al,0xd1;out 0x64,al;a20wait2:in al,0x64;test al,2;jnz a20wait2;mov al,0xdf;out 0x60,al;a20wait3:in al,0x64;test al,2;jnz a20wait3;mov dword ptr [0x70000],0x11223344;mov dword ptr [0x170000],0x55667788;cmp dword ptr [0x70000],0x11223344;jne a20failed;a20ready:;'
    blobs=[('guardbytes',guard,0x100000+manifest['stub_RVA']),('querybytes',query,0x2b24eb),('zwbytes',zw,0x40000),
      ('nativebytes',bytes.fromhex('31c0c3'),0x115eb9),('selectedbytes',bytes.fromhex('b801000000c3'),0x115b44)]
    for label,blob,dest in blobs:code+=f'mov esi,{label};mov edi,{dest};mov ecx,{len(blob)};rep movsb;'
    code+='mov dword ptr [0x115ab8],0x2b24eb;mov dword ptr [0x364b54],0x40000;mov eax,[0x80008];shr eax,8;and eax,15;mov byte ptr [0x138],al;'
    records=[]
    for index,(count,status) in enumerate(CASES):
        state=0x100000+manifest['state_RVA'];output=0x84000+index*32
        code+=f'mov dword ptr [0x83000],{status};mov dword ptr [0x83004],{count};mov dword ptr [0x83008],0;mov edi,{state};xor eax,eax;mov ecx,4;rep stosd;mov ebx,0x100000;call {0x100000+manifest["stub_RVA"]};mov dword ptr [{output}],eax;mov dword ptr [{output+4}],esp;'
        for n in range(4):code+=f'mov eax,[{state+4*n}];mov [{output+8+4*n}],eax;'
        code+=f'mov eax,[0x83008];mov [{output+24}],eax;mov dword ptr [0x80004],{index+1};'
        records.append(dict(index=index,count=count,NTSTATUS=status,address=output))
    code+='mov dword ptr [0x80000],0x57e6d00d;done:hlt;jmp done;a20failed:mov dword ptr [0x80000],0x57e6fa20;jmp done;'
    for label,blob,dest in blobs:code+=label+':.byte '+','.join(map(str,blob))+';'
    b.BENCH=ROM;b.PROFILES=PROFILES;b.CASES=[];b.PROGRAM_TRANSFORM=lambda ignored:code;b.build()
    (ROM/'contract.json').write_text(json.dumps(dict(source_VGA_sha256=manifest['sha256'],WIN32K_sha256=manifest['WIN32K_sha256'],records=records,
      actual_CPU_level_from_reset_signature=True,query_and_guard_bytes_exact=True,ZwQuerySystemInformation_stubbed=True,
      branch_targets_replaced_with_result_sentinels=True,full_driver_or_Windows_not_executed=True,performance_measurement=False,profiles=PROFILES,
      assembly=code),indent=2));print('ENGQUERY CPU ROM BUILT',flush=True)

def summary(data):
    marker,count,signature=struct.unpack_from('<III',data,0x80000);rows=[]
    if marker==0x57e6d00d:
        level=(signature>>8)&15
        for index,(processors,status) in enumerate(CASES):
            chosen,sp,ok,n,cpu,flag,calls,pad=struct.unpack_from('<8I',data,0x84000+index*32);success=status<0x80000000;expected=success and processors==1 and level==3
            assert chosen==int(expected) and flag==int(expected) and sp==0x90000 and ok==int(success) and cpu==level and calls==1
            expected_count=((processors if processors<128 else processors-256)&0xffffffff) if success else 0;assert n==expected_count
            rows.append(dict(processors=processors,status=hex(status),chosen=chosen,stack=hex(sp),BOOL=ok,output_count=hex(n),CPU_level=cpu,calls=calls))
        assert count==len(CASES)
    return dict(bugcheck=['0x0'],processes=[],marker=hex(marker),completed_cases=count,reset_EDX_signature=hex(signature),cases=rows)

def run(name):
    import boot_86box_private_v14 as private
    private.ROOT=R;source=inspect.getsource(private.main).replace("exe=ROOT/'emulator52/86Box.exe'",'exe=Path('+repr(str(NT4/'emulator52/86Box.exe'))+')')
    exec(compile(source,'v57x-engquery-private-ROM','exec'),private.__dict__);sys.argv=[sys.argv[0],'v57x-engquery-ROM-'+name,'90']
    private.main(vm_dir=ROM/name,summary_fn=summary,stop_when=lambda r:r['marker']=='0x57e6d00d',cpu_label=name)

def collect():
    signatures={'am386-dx40':'0x308','intel-dx2-66':'0x433','intel-dx4-100':'0x483','amd-am5x86-133':'0x4e0','amd-am5x86-160':'0x4e0'};rows=[]
    for name,signature in signatures.items():
        path=R/'reports'/('v57x-engquery-ROM-'+name)/'result.json';r=json.loads(path.read_text());assert r['marker']=='0x57e6d00d' and r['reset_EDX_signature']==signature and len(r['cases'])==7
        rows.append(dict(cpu=name,path=str(path),sha256=hashlib.sha256(path.read_bytes()).hexdigest(),result=r))
    (OUT/'CPU-model-tests.json').write_text(json.dumps(dict(status='PASS_FIVE_CPU_MODELS',profiles=rows,cases=35,Windows_or_SMP_boot_certified=False,production_promoted=False),indent=2));print('ENGQUERY FIVE CPU MODELS PASS',flush=True)

if __name__=='__main__':
    action=sys.argv[1]
    if action=='build':build()
    elif action=='collect':collect()
    else:run(action)
