"""Source-bound Am386 boot-animation profile; no bitmap/system-check bypass."""
import hashlib,json,random,struct,subprocess,sys
from pathlib import Path
from perf_storage_v59 import R,sha
from storage_budget_v66 import OUT,admit
from portable_arithmetic_proofs_v56 import dependency
from build_checkpoint_probes_v58 import build
from recover_windows_v57x import FAT16,install
from reset_private_slot_v66 import SLOT
from audit_fat_ownership_v66 import audit

PROFILE=OUT/'boot-timer200'
SOURCE=R/'reports/performance-v62/active/ntoskrnl.exe'

def transformed():
    original=SOURCE.read_bytes();assert hashlib.sha256(original).hexdigest()=='edab541dd609761620ae407d0275887203c9ea0a12f02e410ea77e6799dfa48e';p=dependency('pefile').PE(data=original);assert p.verify_checksum();exports={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name};call=0x1d1df;target=exports['KeSetTimerEx'];assert p.get_data(call-10,10)==bytes.fromhex('b820a107006a32515056');assert p.get_data(call,1)==b'\xe8' and call+5+struct.unpack('<i',p.get_data(call+1,4))[0]==target
    text=next(s for s in p.sections if s.Name.rstrip(b'\0')==b'.text');old_end=text.VirtualAddress+text.Misc_VirtualSize;cave=(old_end+31)&~31;assert cave-old_end>=16 and cave+13<=text.VirtualAddress+text.SizeOfRawData and p.get_data(cave,13)==bytes(13);assert text.Characteristics&0x68000000==0x68000000
    assert all(not cave<=e.address<cave+13 for e in p.DIRECTORY_ENTRY_EXPORT.symbols)
    assert all(not cave<=e.rva<cave+13 for block in p.DIRECTORY_ENTRY_BASERELOC for e in block.entries)
    code=bytes.fromhex('c7442410c8000000')+b'\xe9'+struct.pack('<i',target-(cave+13));hook=b'\xe8'+struct.pack('<i',cave-(call+5));raw=bytearray(original);at_call=p.get_offset_from_rva(call);at_cave=p.get_offset_from_rva(cave);size_at=text.get_field_absolute_offset('Misc_VirtualSize');checksum_at=p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum');raw[at_call:at_call+5]=hook;raw[at_cave:at_cave+13]=code;struct.pack_into('<I',raw,size_at,cave+13-text.VirtualAddress);q=dependency('pefile').PE(data=bytes(raw));struct.pack_into('<I',raw,checksum_at,q.generate_checksum());q=dependency('pefile').PE(data=bytes(raw));assert q.verify_checksum() and len(raw)==len(original) and q.OPTIONAL_HEADER.SizeOfImage==p.OPTIONAL_HEADER.SizeOfImage
    allowed=[(at_call,5),(at_cave,13),(size_at,4),(checksum_at,4)];assert all(any(a<=i<a+n for a,n in allowed) for i,(a,b) in enumerate(zip(original,raw)) if a!=b)
    spec=dict(source_SHA256=hashlib.sha256(original).hexdigest(),output_SHA256=hashlib.sha256(raw).hexdigest(),call_RVA=call,target_RVA=target,thunk_RVA=cave,thunk_bytes=code.hex(),hook_bytes=hook.hex(),old_period_ms=50,new_period_ms=200,padding_owned_bytes=13,old_section_padding_bytes=text.SizeOfRawData-text.Misc_VirtualSize,section_virtual_size_growth=cave+13-old_end,file_size_growth=0,mapped_image_size_growth=0,extra_mapped_pages=0,section_permissions_unchanged=True,source_argument_literal_50_verified=True,scope='One rooted boot-bitmap timer call, private Am386DX40/86Box5.2 profile; default reference kernel and higher-CPU routes retained',patches=[dict(offset=a,before=original[a:a+n].hex(),after=bytes(raw[a:a+n]).hex()) for a,n in allowed])
    return bytes(raw),spec

def prove(raw,spec):
    z=dependency('z3');esp=z.BitVec('ESP',32);flags=z.BitVec('EFLAGS',32);memory=z.Array('memory',z.BitVecSort(32),z.BitVecSort(8));regs=[z.BitVec(n,32) for n in ['EAX','ECX','EDX','EBX','EBP','ESI','EDI']]
    def word(m,a):return z.Concat(*[z.Select(m,a+i) for i in [3,2,1,0]])
    def put(m,a,v):
        for i in range(4):m=z.Store(m,a+i,z.Extract(8*i+7,8*i,v))
        return m
    domain=z.And(z.UGE(esp,0x80002000),z.ULE(esp,0xffffe000),esp&3==0,flags&0x30000==0,word(memory,esp+16)==50)
    checks=[]
    def check(name,condition,want):
        s=z.Solver();s.set(timeout=3000);s.add(domain,condition);answer=str(s.check());assert answer==want,(name,answer);path=PROFILE/(name+'.smt2');path.write_text(s.to_smt2());checks.append(dict(name=name,result=answer,query_SHA256=sha(path)))
    check('domain-satisfiable',z.BoolVal(True),'sat');actual=put(memory,esp+16,z.BitVecVal(200,32));expected=put(memory,esp+16,z.BitVecVal(200,32));check('exact-frame-and-flags-contract',z.Or(actual!=expected,*[g!=g for g in regs],flags!=flags,esp!=esp),'unsat');check('negative-wrong-stack-slot',put(memory,esp+12,z.BitVecVal(200,32))!=expected,'sat')
    uc=dependency('unicorn');x=__import__('unicorn.x86_const',fromlist=['*']);registers=[x.UC_X86_REG_EAX,x.UC_X86_REG_ECX,x.UC_X86_REG_EDX,x.UC_X86_REG_EBX,x.UC_X86_REG_EBP,x.UC_X86_REG_ESI,x.UC_X86_REG_EDI];cases=0
    for base in [0x400000,0x80400000,0x90000000]:
        p=dependency('pefile').PE(data=raw);p.relocate_image(base);image=p.get_memory_mapped_image()
        for seed in range(64):
            rng=random.Random(seed);u=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_32);u.mem_map(base,(len(image)+4095)&~4095);u.mem_write(base,image);u.mem_map(0x70000000,0x4000);sp=0x70002000;values=[rng.getrandbits(32) for _ in registers]
            for reg,v in zip(registers,values):u.reg_write(reg,v)
            u.reg_write(x.UC_X86_REG_ESP,sp);u.reg_write(x.UC_X86_REG_EFLAGS,2|(rng.getrandbits(32)&0xed5));before_flags=u.reg_read(x.UC_X86_REG_EFLAGS);args=[rng.getrandbits(32),500000,0,50,rng.getrandbits(32)];u.mem_write(sp,struct.pack('<5I',*args))
            def stop(machine,address,size,data):
                if address==base+spec['target_RVA']:machine.emu_stop()
            handle=u.hook_add(uc.UC_HOOK_CODE,stop);u.emu_start(base+spec['call_RVA'],base+spec['call_RVA']+5,count=20);assert u.reg_read(x.UC_X86_REG_EIP)==base+spec['target_RVA'] and u.reg_read(x.UC_X86_REG_ESP)==sp-4 and u.reg_read(x.UC_X86_REG_EFLAGS)==before_flags and [u.reg_read(r) for r in registers]==values;want=[base+spec['call_RVA']+5,*args];want[4]=200;assert list(struct.unpack('<6I',u.mem_read(sp-4,24)))==want
            u.hook_del(handle);u.mem_write(base+spec['target_RVA'],bytes.fromhex('c21400'));u.emu_start(base+spec['target_RVA'],base+spec['call_RVA']+5,count=2);assert u.reg_read(x.UC_X86_REG_ESP)==sp+20 and u.reg_read(x.UC_X86_REG_EIP)==base+spec['call_RVA']+5;cases+=1
    return dict(SMT=checks,exact_machine_code_ABI_cases=cases,load_bases=3,registers_flags_return_and_stack_cleanup_preserved=True,semantic_change='Only this animation timer Period becomes200ms; system clock and other timers unchanged',Windows_boot_certified=False)

def prepare():
    admit(12<<20,'small');PROFILE.mkdir(exist_ok=False);raw,spec=transformed();proof=prove(raw,spec);spec['proof']=proof;(PROFILE/'profile.json').write_text(json.dumps(spec,indent=2))
    text=(R/'guest_original_boot_v66.c').read_text();anchor="p[4]=p[5]='6';p[6]='V'";assert text.count(anchor)==1;text=text.replace(anchor,"p[4]='6';p[5]='7';p[6]='V'");source=R/'guest_original_boot_timer200_v66.c';assert not source.exists();source.write_text(text);result=build(source,PROFILE/'probe.exe',['-lkernel32','-ladvapi32','-lgdi32','-luser32']);cc=Path(result['arguments'][0]);output=subprocess.run([str(cc.with_name('i686-w64-mingw32-nm.exe')),'--defined-only',result['executable']],capture_output=True,text=True,check=True,creationflags=0x08000000).stdout;names={x.split()[-1]:int(x.split()[0],16) for x in output.splitlines() if len(x.split())==3};old=json.loads((OUT/'original-boot/build.json').read_text())
    result.update(startup=old['startup'],phase_VA=names['_v66_phase'],rows_VA=names['_v66_rows'],baseline_VA=names['_v66_baseline'],maintenance_VA=names['_v66_maintenance'],included_source_SHA256=sha(R/'guest_storage_integrity_v66.c'),maintenance_header_SHA256=sha(R/'native_boot_check_v66.h'),marker_prefix='B67V',required_checkpoints=[1],wall_budget_seconds=3600,kernel_profile=str(PROFILE/'profile.json'),kernel_live_windows=[dict(name='rooted-boot-timer-call',RVA=spec['call_RVA'],bytes=spec['hook_bytes']),dict(name='timer-period-tailcall',RVA=spec['thunk_RVA'],bytes=spec['thunk_bytes'])]);(PROFILE/'build.json').write_text(json.dumps(result,indent=2));print('TIMER200_PROFILE_PREPARED_ABI_CASES',proof['exact_machine_code_ABI_cases'],spec['output_SHA256'],flush=True)

def apply():
    assert (PROFILE/'profile.json').exists() and not (PROFILE/'activation.json').exists();parent=json.loads((OUT/'slot-archives/v66-original52-warm-init-wait.json').read_text());assert parent['roundtrip_verified'] and sha(SLOT/'disk.img')==parent['disk_SHA256'];raw,spec=transformed();assert spec['output_SHA256']==json.loads((PROFILE/'profile.json').read_text())['output_SHA256'];fs=FAT16(SLOT/'disk.img');a='/WINNT.1/SYSTEM32/NTOSKRNL.EXE';b='/WINNT.1/SYSTEM32/V66KRNL.EXE'
    try:
        before=audit(fs,hashes=True);ini=fs.content('/BOOT.INI');entries=[(fs.files[p]['dir_offset'],fs.read(fs.files[p]['dir_offset'],32)) for p in [a,b]];assert hashlib.sha256(fs.content(a)).hexdigest()==hashlib.sha256(fs.content(b)).hexdigest()==spec['source_SHA256'];chain=fs.clusters(fs.files[a]['cluster']);assert max((fs.dataat+(c-2)*fs.spc*fs.bps)//512+fs.spc for c in chain)<1024*16*63
    finally:fs.close()
    with (SLOT/'disk.img').open('r+b') as f:
        for (at,record),new in zip(entries,[entries[1][1][:11],entries[0][1][:11]]):f.seek(at);assert f.read(32)==record;f.seek(at);assert f.write(new)==11
    assert b'/KERNEL=' not in ini.upper() and b'NOGUIBOOT' not in ini.upper();modified=ini.replace(b'/SOS',b'/SOS /KERNEL=V66KRNL.EXE');build_record=json.loads((PROFILE/'build.json').read_text());changes=[install(SLOT/'disk.img',b,raw),install(SLOT/'disk.img','/BOOT.INI',modified),install(SLOT/'disk.img',build_record['startup'],Path(build_record['executable']).read_bytes())];fs=FAT16(SLOT/'disk.img')
    try:
        after=audit(fs,hashes=True);expected=dict(before['logical_file_SHA256']);expected[b]=spec['output_SHA256'];expected['/BOOT.INI']=hashlib.sha256(modified).hexdigest();expected[build_record['startup']]=build_record['exe_sha256'];assert expected==after['logical_file_SHA256'] and not after['crosslinked_clusters'] and not after['short_chains'] and after['FAT_copies_equal'];assert fs.clusters(fs.files[b]['cluster'])==chain and hashlib.sha256(fs.content(a)).hexdigest()==spec['source_SHA256']
    finally:fs.close()
    root=OUT/'original-boot';old=(root/'build.json').read_bytes();(root/'build-baseline50.json').write_bytes(old)
    if not (root/'run04/build.json').exists():(root/'run04/build.json').write_bytes(old)
    build_record['expected_disk_SHA256']=sha(SLOT/'disk.img');(PROFILE/'build.json').write_text(json.dumps(build_record,indent=2));(root/'build.json').write_text(json.dumps(build_record,indent=2));record=dict(status='PRIVATE_TIMER200_PROFILE_ACTIVATED_WINDOWS_TEST_PENDING',parent_archive=parent['label'],after_disk_SHA256=build_record['expected_disk_SHA256'],changes=changes,boot_ini=modified.decode(),reference_NTOS_bytes_preserved=True,alternate_kernel_reuses_existing_low_clusters=True,new_full_RAW_copy_created=False,all_other_logical_file_SHA256_equal=True,Autochk_and_SFC_not_disabled=True,BOOTVID_binary_unchanged=True);(PROFILE/'activation.json').write_text(json.dumps(record,indent=2));print(record['status'],flush=True)

if __name__=='__main__':
    if '--apply' in sys.argv:apply()
    else:prepare()
